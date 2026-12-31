# SESSION — apex-eyes

## Status
Completed UNIT-19 (public GitHub readiness polish); queue complete and ready for `v1.1.0` `gorelease`.

## Next
Queue complete

## Carry-Forward
- Optional operator follow-up: copy self-hosted `syne-latin-700-normal.woff2` and `OFL.txt` from `aa-design/themes/apex-slate/assets/fonts/` into `browser-badge/` if Syne-Bold rendering is desired for the `APEX-EYES` popup wordmark.
- Optional future unit: add read-only `ref` support to `search_code` (e.g., via `git grep`) if needed.
- Operator follow-up on apex-air: `rsync` `browser-badge/` to `~/.config/apex-eyes/browser-badge` and load that local copy in `brave://extensions` so it persists across Mac restarts.
- Release follow-up: cut `v1.1.0` via `gorelease` in a fresh thread (lockstep version bump + `CHANGELOG.md` + `PROJECT_CARD.md` + tag) before flipping `apex-op/apex-eyes` public.
