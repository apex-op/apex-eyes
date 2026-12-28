"""Daemon entrypoint for apex-eyes (`python -m apex_eyes`)."""

from __future__ import annotations

import logging

import uvicorn
from starlette.types import ASGIApp

from apex_eyes.app import create_app
from apex_eyes.config import Settings

DEFAULT_GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS = 2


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
    settings = Settings.from_env()

    server_ref: list[uvicorn.Server] = []

    def request_shutdown() -> None:
        if server_ref:
            server_ref[0].should_exit = True

    app = create_app(settings, on_shutdown=request_shutdown)
    config = build_uvicorn_config(app, settings)
    server = uvicorn.Server(config)
    server_ref.append(server)
    server.run()


if __name__ == "__main__":
    main()
