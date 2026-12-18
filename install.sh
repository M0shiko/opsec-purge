#!/usr/bin/env bash
# opsec-purge installer.
#   ./install.sh               install Claude Code skill + CLI
#   ./install.sh --skill-only  only ~/.claude/skills/opsec-purge
#   ./install.sh --cli-only    only the `opsec-purge` command
#   ./install.sh --uninstall
# Env: SKILL_DIR (default ~/.claude/skills/opsec-purge), BIN_DIR (default ~/.local/bin),
#      SHARE_DIR (default ~/.local/share/opsec-purge)
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd -P)"
SKILL_DIR="${SKILL_DIR:-$HOME/.claude/skills/opsec-purge}"
BIN_DIR="${BIN_DIR:-$HOME/.local/bin}"
SHARE_DIR="${SHARE_DIR:-$HOME/.local/share/opsec-purge}"
DO_SKILL=1; DO_CLI=1; UNINSTALL=0
for a in "$@"; do
  case "$a" in
    --skill-only) DO_CLI=0 ;;
    --cli-only) DO_SKILL=0 ;;
    --uninstall) UNINSTALL=1 ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done

if [ "$UNINSTALL" = 1 ]; then
  rm -rf "$SKILL_DIR" "$SHARE_DIR"; rm -f "$BIN_DIR/opsec-purge"
  echo "removed opsec-purge"; exit 0
fi

copy_tree() {  # $1 dest ; copies skill/opsec-purge without xattrs
  rm -rf "$1"; mkdir -p "$1/scripts"
  cp "$SRC/skill/opsec-purge/SKILL.md" "$1/"
  cp "$SRC/skill/opsec-purge/scripts/purge.sh" "$SRC/skill/opsec-purge/scripts/audit.py" "$1/scripts/"
  chmod 755 "$1/scripts/purge.sh" "$1/scripts/audit.py"
}

if [ "$DO_SKILL" = 1 ]; then
  copy_tree "$SKILL_DIR"
  echo "[+] Claude Code skill -> $SKILL_DIR   (use: /opsec-purge <path>)"
fi
if [ "$DO_CLI" = 1 ]; then
  copy_tree "$SHARE_DIR/skill/opsec-purge"
  mkdir -p "$SHARE_DIR/bin" "$BIN_DIR"
  cp "$SRC/bin/opsec-purge" "$SHARE_DIR/bin/opsec-purge"; chmod 755 "$SHARE_DIR/bin/opsec-purge"
  ln -sf "$SHARE_DIR/bin/opsec-purge" "$BIN_DIR/opsec-purge"
  echo "[+] CLI -> $BIN_DIR/opsec-purge"
  case ":$PATH:" in *":$BIN_DIR:"*) ;; *) echo "    note: add $BIN_DIR to your PATH" ;; esac
fi
command -v python3 >/dev/null 2>&1 || echo "[!] python3 >= 3.8 not found: install it, the engine and audit need it"
echo "    run 'opsec-purge doctor' to see optional tools (exiftool, qpdf, mat2, gitleaks, git-filter-repo, ffmpeg)"
