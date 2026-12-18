# Security policy

## Reporting a leak the tool misses
A file type, metadata field or pattern that survives `opsec-purge` while `check` still reports
PASS is a **security bug**. Please report it privately through GitHub's
"Report a vulnerability" (Security Advisories) on this repository, not in a public issue.

**Never attach real personal files.** Send a synthetic file that shows the problem, built with
made-up names, or a short script that generates one (see `tests/run.sh` for examples).

## Scope and limits
opsec-purge removes *machine-readable* traces. It does not anonymise visible content (faces,
screenshots, page text), writing or code style, or what the data itself reveals. A PASS is
necessary, not sufficient. See "What it cannot do" in the README.
