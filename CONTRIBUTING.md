# Contributing

1. Every new leak vector needs a **regression test** in `tests/run.sh`: plant a canary in a
   fixture, purge, and assert the canary is gone. Use made-up identities (see `CANARY_*`).
2. Every remover needs a matching **detector** in `audit.py`, so the audit catches the leak
   even when the remover is skipped (missing tool).
3. Keep the dependency contract: bash 3.2 + POSIX userland + Python 3.8 stdlib. External tools
   are optional and must degrade gracefully (warn with brew/apt hints, keep going).
4. Never modify the source tree; all work happens on the copy.
5. Run `make lint test` before opening a PR. CI runs on Linux and macOS with minimal and full toolsets.
6. Do not commit real personal data, ever, including in issues, test fixtures or screenshots.
