# Changelog

## 1.1.0 (2026-12-18)
- **Fix (critical):** Python was launched under `LC_ALL=C`, which made interpreters whose
  `site-packages` contain non-ASCII `.pth` files (e.g. Anaconda) crash at startup. The probe then
  reported "python3 missing" and the text/PII/secret engine and audit were silently skipped.
  Python now runs with `PYTHONUTF8=1 -I -S` (UTF-8, isolated, no site-packages; stdlib only).
- New standalone CLI `bin/opsec-purge` (`purge`, `check`, `rescrub`, `package`, `doctor`), usable without Claude.
- New `install.sh` (skill and/or CLI, uninstall).
- End-to-end regression suite `tests/run.sh` with canary identities, CI on Linux + macOS.

## 1.0.0
- Initial release: `SKILL.md`, `purge.sh`, `audit.py`.
