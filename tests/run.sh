#!/usr/bin/env bash
# End-to-end regression tests. Builds leaky fixtures, purges them, asserts the leaks are gone.
# Usage: tests/run.sh      (needs bash, git, python3; optional tools improve coverage)
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
CLI="$ROOT/bin/opsec-purge"
T="${KEEP_T:-$(mktemp -d)}"; [ -n "${KEEP_T:-}" ] || trap 'rm -rf "$T"' EXIT
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$1"; [ -n "${GITHUB_ACTIONS:-}" ] && echo "::error title=test failed::$1"; return 0; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }

# Unique canaries so we never depend on the CI machine's real identity
CANARY_NAME="Zorblax Quintrell"
CANARY_USER="zquintrell"
SRC="$T/My Project ü"            # spaces + non-ASCII path (regression: locale crash)
mkdir -p "$SRC/.vscode" "$SRC/__MACOSX" "$SRC/sub"
cat > "$SRC/notes.txt" <<TXT
Author: $CANARY_NAME
log: /Users/$CANARY_USER/work/app and /home/$CANARY_USER/x and C:\\Users\\$CANARY_USER\\Desktop
home: $HOME/projects/thing
lan: 192.168.13.37 10.20.30.40 172.20.1.2 mac 3c:22:fb:12:34:56
mail: someone.real@corp-internal.net phone +1 415 555 0199
aws=AKIAZQ3EXAMPLE7XYZ12
ghp=ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789
stamp: 2024-05-03T10:22:11+02:00
TXT
printf 'OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz0123456789ABCD\n' > "$SRC/.env"
printf '\000\005\026\007\000\002\000\000Mac OS X        ' > "$SRC/._notes.txt"; touch "$SRC/.DS_Store" "$SRC/Thumbs.db" "$SRC/sub/file.swp" "$SRC/.vscode/settings.json"
printf '<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><metadata>$CANARY_NAME</metadata><!-- /Users/%s/a.svg --></svg>\n' "$CANARY_USER" > "$SRC/pic.svg"
# Office docx with author / company
python3 -I -S - "$SRC/report.docx" "$CANARY_NAME" <<'PY'
import sys, zipfile
p, name = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(p, "w") as z:
    z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
    z.writestr("docProps/core.xml", f'<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/"><dc:creator>{name}</dc:creator><cp:lastModifiedBy>{name}</cp:lastModifiedBy><dcterms:created>2024-05-03T10:22:11+02:00</dcterms:created><cp:revision>42</cp:revision></cp:coreProperties>')
    z.writestr("docProps/app.xml", '<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Company>Zorblax Industries</Company><TotalTime>999</TotalTime></Properties>')
    z.writestr("word/document.xml", '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>')
PY
# JPEG with EXIF (APP1 with GPS-ish Make tag) built by hand: SOI, APP1 'Exif', EOI
python3 -I -S - "$SRC/photo.jpg" <<'PY'
import sys, struct
ifd = b"II*\x00\x08\x00\x00\x00" + struct.pack("<H", 1) + struct.pack("<HHII", 0x010F, 2, 6, 26) + b"\x00\x00\x00\x00" + b"Canon\x00"
app1 = b"Exif\x00\x00" + ifd
jpg = b"\xff\xd8" + b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + b"\xff\xd9"
open(sys.argv[1], "wb").write(jpg)
PY
# Nested zip containing a leaky text file
( cd "$T" && mkdir -p inner && echo "inner path /Users/$CANARY_USER/secret" > inner/a.txt && zip -qr "$SRC/bundle.zip" inner )
# Git repo with identity + timezone in history
( cd "$SRC" && git init -q && git add -A && GIT_AUTHOR_DATE="2024-05-03T10:22:11+02:00" GIT_COMMITTER_DATE="2024-05-03T10:22:11+02:00" \
  git -c user.name="$CANARY_NAME" -c user.email="$CANARY_USER@corp-internal.net" commit -qm "wip by $CANARY_USER" )
SRC_SUM="$(cd "$SRC" && find . -type f -not -path './.git/*' -exec cksum {} + | sort | cksum)"

echo "== 1. audit detects leaks in the raw source"
"$CLI" check "$SRC" --redact-term "$CANARY_NAME" >"$T/raw.txt" 2>&1; rc=$?
check "audit FAILS on unpurged source (rc=$rc)" '[ $rc -ne 0 ]'

echo "== 2. full purge"
"$CLI" purge "$SRC" --redact-term "$CANARY_NAME" --redact-term "$CANARY_USER" --redact-term "Zorblax Industries" >"$T/purge.txt" 2>&1; rc=$?
OUT="$(ls -d "$SRC"_purged_* 2>/dev/null | grep -v opsec-report | head -1)"
check "purge exits 0 or 3 (rc=$rc)" '[ $rc -eq 0 ] || [ $rc -eq 3 ]'
check "output directory created" '[ -d "$OUT" ]'
check "engine actually ran (no 'python3 missing')" '! grep -q "python3 missing" "$T/purge.txt"'
check "audit PASS reported" 'grep -q "audit *: PASS" "$T/purge.txt"'

echo "== 3. source untouched"
NOW_SUM="$(cd "$SRC" && find . -type f -not -path './.git/*' -exec cksum {} + | sort | cksum)"
check "source files unchanged" '[ "$SRC_SUM" = "$NOW_SUM" ]'
check "source .git still present" '[ -d "$SRC/.git" ]'

echo "== 4. breadcrumbs removed"
for f in .git .DS_Store ._notes.txt Thumbs.db sub/file.swp .vscode __MACOSX .env; do
  check "removed $f" '[ ! -e "$OUT/$f" ]'
done

echo "== 5. no canary survives anywhere (including inside archives/office files)"
dump() { find "$OUT" -type f -print0 | xargs -0 cat; for z in $(find "$OUT" -name '*.zip' -o -name '*.docx'); do unzip -p "$z" 2>/dev/null; done; }
for s in "$CANARY_NAME" "$CANARY_USER" "Zorblax" "192.168.13.37" "10.20.30.40" "3c:22:fb:12:34:56" \
         "someone.real@" "AKIAZQ3EXAMPLE7XYZ12" "ghp_aBcDeF" "+02:00" "Canon"; do
  check "absent: $s" '! dump | LC_ALL=C grep -aqF -- "$s"'
done

# generic CI/system accounts (runner, ubuntu, root...) are deliberately kept: they identify no one
case "$(basename "$HOME")" in runner|ubuntu|root|admin|user|vagrant|ec2-user) ;; *)
case "$HOME" in /Users/?*|/home/?*) check "absent: real \$HOME path" '! dump | LC_ALL=C grep -aqF -- "$HOME/"' ;; esac ;; esac

echo "== 6. timestamps normalized to 2000-01-01T00:00:00Z"
bad_ts="$(find "$OUT" -newermt '2000-01-01 00:00:01 UTC' 2>/dev/null | head -1)"
check "no file newer than epoch" '[ -z "$bad_ts" ]'

echo "== 7. standalone audit on output passes at medium"
"$CLI" check "$OUT" --redact-term "$CANARY_NAME" --fail-on high >"$T/a2.txt" 2>&1; rc=$?
check "audit PASS on output (rc=$rc)" '[ $rc -eq 0 ]'

echo "== 8. deterministic packaging"
"$CLI" package "$OUT" --archive zip --archive-name release >"$T/p1.txt" 2>&1
Z1="$(grep -o '/[^ ]*\.zip' "$T/p1.txt" | tail -1)"
check "archive produced" '[ -n "$Z1" ] && [ -f "$Z1" ]'
if [ -n "$Z1" ] && [ -f "$Z1" ]; then
  h1="$(cksum < "$Z1")"; mv "$Z1" "$T/first.zip"
  "$CLI" package "$OUT" --archive zip --archive-name release >/dev/null 2>&1
  check "archive is byte-identical on rebuild" '[ "$h1" = "$(cksum < "$Z1")" ]'
fi

echo "== 9. safety refusals"
"$CLI" purge "$HOME" >/dev/null 2>&1; rc=$?
check "refuses home directory (rc=$rc)" '[ $rc -eq 2 ]'
"$CLI" purge / >/dev/null 2>&1; rc=$?
check "refuses / (rc=$rc)" '[ $rc -eq 2 ]'

echo "== 10. --rewrite-git keeps history but anonymizes it"
SRC2="$T/repo2"; mkdir -p "$SRC2"
( cd "$SRC2" && git init -q && echo "hi" > a.txt && git add -A && GIT_AUTHOR_DATE="2024-05-03T10:22:11+02:00" GIT_COMMITTER_DATE="2024-05-03T10:22:11+02:00" \
  git -c user.name="$CANARY_NAME" -c user.email="$CANARY_USER@corp-internal.net" commit -qm "fix from $CANARY_USER" )
"$CLI" purge "$SRC2" --rewrite-git --redact-term "$CANARY_NAME" --redact-term "$CANARY_USER" >"$T/rw.txt" 2>&1; rc=$?
OUT2="$(ls -d "$SRC2"_purged_* 2>/dev/null | grep -v opsec-report | head -1)"
check "rewrite purge ran (rc=$rc)" '[ -d "$OUT2/.git" ]'
if [ -d "$OUT2/.git" ]; then
  LOG="$(git -C "$OUT2" log --all --format='%an|%ae|%cn|%ce|%ad|%cd|%B' --date=raw 2>/dev/null)"
  check "history has commits" '[ -n "$LOG" ]'
  check "no canary in history" '! printf "%s" "$LOG" | grep -qiE "zorblax|zquintrell|corp-internal"'
  check "all dates are +0000" '! printf "%s" "$LOG" | grep -qE "[+-](0[1-9]|1[0-9])[0-9]{2}"'
fi

echo; echo "passed: $PASS  failed: $FAIL"
if [ "$FAIL" -ne 0 ]; then
  echo "--- purge log tail"; tail -60 "$T/purge.txt"
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    msg="$(grep -E 'DEGRADED|WARNING|FATAL|Traceback|Error|RESULT|\[(CRITICAL|HIGH)\]|  - ' "$T/purge.txt" | head -40 | sed 's/%/%25/g' | awk '{printf "%s%%0A", $0}')"
    echo "::error title=purge log::$msg"
  fi
  exit 1
fi
