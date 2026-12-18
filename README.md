# opsec-purge

**Share files without the hidden trail that leads back to you.**

Every file you post online can carry invisible "cyber breadcrumbs": the GPS location in a photo,
your timezone in a PDF, your real name in a Word document, `/Users/yourname` in a log, your
laptop's hostname, your Wi‑Fi's private IP, your git email in every commit. opsec-purge removes
them from a **copy** of your files, then runs an independent forensic audit that must pass.

It works as a **standalone command-line tool** for anyone, and as a **Claude Code skill**, where Claude
also reviews what regular expressions can't catch, like names in comments, client codenames and faces in screenshots.

```
your folder ──► copy ──► deterministic purge ──► (Claude contextual review) ──► audit ──► PASS
   (never touched)                                                                    │
                                    fix findings, rescrub ◄────────────────────────────┘
```

## Quick start

```bash
git clone https://github.com/<you>/opsec-purge.git && cd opsec-purge
./install.sh                    # CLI (~/.local/bin/opsec-purge) + Claude skill (~/.claude/skills)

opsec-purge check ~/Desktop/to-share         # read-only: what would leak?
opsec-purge ~/Desktop/to-share \
    --redact-term "Jane Doe" --redact-term "Acme Corp"   # purge into to-share_purged_<UTC>
opsec-purge package ~/Desktop/to-share_purged_* --archive zip --archive-name release
```

In Claude Code: `/opsec-purge ~/Desktop/to-share`

Run `opsec-purge doctor` to see which optional tools are installed. Without them, every other layer still runs.

## What it removes

| Vector | Examples |
|---|---|
| **Photo & media metadata** | EXIF, GPS, XMP, IPTC, maker notes, camera serials, `OffsetTime*`, video/audio tags |
| **Timezone & time** | PDF `/CreationDate +02:00`, Office `core.xml`, offset timestamps in text → UTC, all file times → `2000-01-01T00:00:00Z`, macOS birth time |
| **Documents** | Office/ODF author, company, revision, total edit time, comments; PDF Info/XMP/old revisions |
| **Archives** | zip/tar/gz rebuilt recursively without uid/gid/owner/timestamps; deterministic `--package` |
| **OS & editor junk** | `.DS_Store`, AppleDouble `._*`, `__MACOSX`, `Thumbs.db`, `desktop.ini`, `.Spotlight-V100`, swap files, `.vscode/`, `.idea/`, caches |
| **Extended attributes** | `com.apple.quarantine` (download URL!), `FinderInfo`, `metadata:*`, ACLs, file flags |
| **Identity & network** | home paths (`/Users/x`, `/home/x`, `C:\Users\x`), `$USER`, full name, hostname, private IPs, MAC addresses, internal domains |
| **Secrets & PII** | API keys, tokens, private keys, `.env`, `.netrc`, emails, phone numbers (+ optional gitleaks) |
| **Git history** | `.git` stripped by default, or `--rewrite-git` → anonymous authors, UTC epoch dates, scrubbed messages and blobs |

Your machine's identity (username, full name, hostnames, git identity, DNS search domains) is
**auto-detected**. Add names it can't know (clients, coworkers, codenames) with `--redact-term` or `--redact-file`.

## Safety design

- **Non-destructive:** the source is never modified. Output goes to `<target>_purged_<UTC>`.
- **Refuses dangerous targets:** `/`, your home directory, system directories.
- **No network.** Nothing is uploaded anywhere.
- **The report stays outside the output** (`<output>.opsec-report/`). It maps back to the original, so delete it when you're done.
- **Graceful degradation:** a missing tool is reported as DEGRADED with the exact `brew`/`apt` install line. It never fails silently.

## What it cannot do (read this)

A PASS means no *machine-detectable* trace was found. It does **not** anonymise:
- **visible content**: faces, screens, browser tabs, menu-bar clocks or names *in the pixels* of a screenshot, and page text in a PDF;
- **style**: writing style, code style, choice of libraries;
- **the data itself**: what the project is about, who could have it;
- **upload metadata** that a platform adds, or copies you already shared.

Filesystem `ctime` cannot be set from userland. Archives built with `package` don't carry it.

## Optional tools

| Tool | Adds | macOS | Debian/Ubuntu |
|---|---|---|---|
| exiftool | HEIC/TIFF/RAW/video metadata | `brew install exiftool` | `sudo apt install libimage-exiftool-perl` |
| qpdf | full PDF rewrite (drops old revisions) | `brew install qpdf` | `sudo apt install qpdf` |
| git-filter-repo | faster, complete `--rewrite-git` | `brew install git-filter-repo` | `sudo apt install git-filter-repo` |
| gitleaks | second secret detector | `brew install gitleaks` | `sudo apt install gitleaks` |
| mat2 | extra formats (epub, torrent, audio) | `brew install mat2` | `sudo apt install mat2` |
| ffmpeg | lossless A/V remux without metadata | `brew install ffmpeg` | `sudo apt install ffmpeg` |

Required: bash 3.2+, Python 3.8+ (stdlib only), git (for repos).

## Repository layout

```
bin/opsec-purge                  standalone CLI
skill/opsec-purge/SKILL.md       Claude Code skill (workflow + guardrails)
skill/opsec-purge/scripts/       purge.sh (engine) and audit.py (verifier)
tests/run.sh                     end-to-end tests with canary identities
install.sh                       installer / uninstaller
```

## Contributing & security

Found a trace that survives while the audit says PASS? That's a security bug. See [SECURITY.md](SECURITY.md).
New vectors need a canary test plus a detector. See [CONTRIBUTING.md](CONTRIBUTING.md).

MIT licensed. See [LICENSE](LICENSE).
