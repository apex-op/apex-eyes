"""Daemon entrypoint for apex-eyes (`python -m apex_eyes`)."""

from __future__ import annotations

import logging
import os
import socket

import uvicorn
from starlette.types import ASGIApp

from apex_eyes.app import create_app
from apex_eyes.config import Settings

DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS = 2

logger = logging.getLogger(__name__)


def sd_notify(state: str, *, notify_socket: str | None = None) -> bool:
    """Send a systemd `sd_notify` datagram over stdlib `AF_UNIX`/`SOCK_DGRAM`."""
    addr = os.environ.get("NOTIFY_SOCKET") if notify_socket is None else notify_socket
    if not addr:
        return False
    if len(addr) < 2 or addr[0] not in {"/", "@"}:
        logger.warning("Ignoring invalid NOTIFY_SOCKET address: %r", addr)
        return False

    sock_addr = "\0" + addr[1:] if addr.startswith("@") else addr
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(state.encode("utf-8"), sock_addr)
    except OSError as exc:
        logger.warning("Failed to send systemd notification %r: %s", state, exc)
        return False
    return True


class NotifyUvicornServer(uvicorn.Server):
    """Uvicorn server emitting systemd READY=1 after bind+listen and STOPPING=1 on shutdown."""

    def __init__(self, config: uvicorn.Config, *, notify_socket: str | None = None) -> None:
        super().__init__(config)
        self._notify_socket = notify_socket

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        await super().startup(sockets=sockets)
        if self.started:
            sd_notify("READY=1", notify_socket=self._notify_socket)

    async def shutdown(self, sockets: list[socket.socket] | None = None) -> None:
        sd_notify("STOPPING=1", notify_socket=self._notify_socket)
        await super().shutdown(sockets=sockets)


def build_uvicorn_config(app: ASGIApp, settings: Settings) -> uvicorn.Config:
    """Build a hardened loopback uvicorn Config with bounded graceful shutdown."""
    return uvicorn.Config(
        app=app,
        host=settings.host,
        port=settings.port,
        proxy_headers=False,
        server_header=False,
        timeout_graceful_shutdown=DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS,
    )


def main() -> None:
    """Load validated loopback settings and run the uvicorn ASGI server."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    # Remove NOTIFY_SOCKET from process env so child git/rg subprocesses never inherit it.
    notify_socket = os.environ.pop("NOTIFY_SOCKET", None)
    settings = Settings.from_env()

    server_ref: list[uvicorn.Server] = []

    def request_shutdown() -> None:
        if server_ref:
            server_ref[0].should_exit = True

    app = create_app(settings, on_shutdown=request_shutdown)
    config = build_uvicorn_config(app, settings)
    server = NotifyUvicornServer(config, notify_socket=notify_socket)
    server_ref.append(server)
    server.run()


if __name__ == "__main__":
    main()
