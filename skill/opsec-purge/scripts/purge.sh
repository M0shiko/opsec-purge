#!/usr/bin/env bash
# =============================================================================
#  opsec-purge / purge.sh
#  Deterministic sanitizer: strips cyber breadcrumbs, PII, host artifacts,
#  VCS metadata and timezone leaks from a COPY of a directory or file.
#
#  Compatible with: macOS (bash 3.2+, BSD userland), Linux (GNU userland).
#  Hard requirements: bash, find, cp, touch.  Strongly recommended: python3.
#  Optional (auto-detected): mat2, exiftool, qpdf, gitleaks, git-filter-repo,
#                            ffmpeg, SetFile (macOS), xattr/setfattr.
#
#  The source is NEVER modified. Output: <target>_purged_<UTC timestamp>
#  Report (kept OUTSIDE the output tree): <output>.opsec-report/
#
#  Exit codes: 0 = all layers ran
#              1 = fatal error (nothing or partial output)
#              2 = usage error
#              3 = completed, but one or more layers were degraded/skipped,
#                  or the post-purge audit did not pass
# =============================================================================
set -u
set -o pipefail
umask 022
export LC_ALL=C
export TZ=UTC                 # every time-handling tool below runs in UTC
export PYTHONUTF8=1           # LC_ALL=C would otherwise force ASCII mode and crash on non-ASCII .pth files
export PYTHONIOENCODING=utf-8
export COPYFILE_DISABLE=1     # macOS: never emit AppleDouble ._ files (tar/cp)
export COPY_EXTENDED_ATTRIBUTES_DISABLE=1

VERSION="1.1.0"
EPOCH=946684800                     # 2000-01-01T00:00:00Z
EPOCH_ISO="2000-01-01T00:00:00Z"
TOUCH_STAMP="200001010000.00"       # [[CC]YY]MMDDhhmm[.SS], interpreted in TZ=UTC

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd -P)"
AUDIT_PY="$SCRIPT_DIR/audit.py"

# ----------------------------------------------------------------------------- defaults
VCS_MODE="strip"          # strip | rewrite | keep
OUT=""
TARGET=""
MODE="purge"              # purge | rescrub | package | dryrun
ARCHIVE_FMT=""            # zip | tgz
ARCHIVE_NAME=""
GIT_NAME="Anonymous"
GIT_EMAIL="anonymous@example.invalid"
KEEP_ICC=0; KEEP_TEXT_TZ=0; NO_SECRETS=0; NO_PII=0; KEEP_CREDS=0
MAT2_PDF=0; BINARY_PATH_SCRUB=0; NO_AUDIT=0; NO_RENAME=0; REDACT_TZ_NAMES=0
NO_BARE_USERNAME=0
REDACT_TERMS=(); REDACT_FILES=(); INTERNAL_DOMAINS=(); ALLOW_EMAIL_DOMAINS=()

DEGRADED=0
WARN_COUNT=0
OS_KIND="$(uname -s 2>/dev/null || echo unknown)"
IS_MAC=0; [ "$OS_KIND" = "Darwin" ] && IS_MAC=1

# ----------------------------------------------------------------------------- logging
LOG_FILE=""
_ts() { date -u +%H:%M:%SZ; }
_emit() { printf '%s\n' "$*"; if [ -n "$LOG_FILE" ]; then printf '%s\n' "$*" >>"$LOG_FILE"; fi; }
info()  { _emit "[$(_ts)] [*] $*"; }
ok()    { _emit "[$(_ts)] [+] $*"; }
warn()  { WARN_COUNT=$((WARN_COUNT+1)); _emit "[$(_ts)] [!] WARNING: $*"; }
degr()  { DEGRADED=1; WARN_COUNT=$((WARN_COUNT+1)); _emit "[$(_ts)] [!] DEGRADED: $*"; }
die()   { _emit "[$(_ts)] [x] FATAL: $*"; exit 1; }
section(){ _emit ""; _emit "==== $* ===="; }
have()  { command -v "$1" >/dev/null 2>&1; }

usage() {
cat <<'EOF'
opsec-purge purge.sh -- sanitize a COPY of a directory/file before external sharing

USAGE
  purge.sh [options] <target>                 full purge into <target>_purged_<UTC>
  purge.sh --rescrub <purged_dir> [options]   re-run content layers IN PLACE on an
                                              existing *_purged_* output (after manual
                                              review, e.g. with new --redact-term values)
  purge.sh --package <purged_dir> --archive zip|tgz [--archive-name NAME]
                                              deterministic archive of a purged dir
  purge.sh --dry-run <target>                 inventory only, writes nothing

VCS
  --strip-git            delete .git/.hg/.svn/... entirely (DEFAULT)
  --rewrite-git          keep git history but rewrite identities, dates (fixed UTC
                         epoch), messages, ref/file names and blob contents
  --keep-git             leave .git untouched (NOT recommended; audit will flag it)
  --git-name NAME        identity for --rewrite-git   (default: Anonymous)
  --git-email EMAIL      identity for --rewrite-git   (default: anonymous@example.invalid)

REDACTION
  --redact-term TERM     extra literal to redact, case-insensitive (repeatable):
                         real names, org names, project codenames, client names
  --redact-file FILE     file with one redact term per line (# comments allowed)
  --internal-domain D    internal DNS suffix to replace (repeatable), e.g. corp.acme.com
  --allow-email-domain D email domain to leave untouched (repeatable)
  --redact-tz-names      replace IANA zone names (Europe/Berlin...) with Etc/UTC
  --no-bare-username     only replace $USER inside paths, not as a bare word
  --no-secrets           skip the secret/token regex layer (NOT recommended)
  --no-pii               skip email + phone redaction
  --keep-text-tz         do not convert offset timestamps in text files to UTC
  --binary-path-scrub    same-length overwrite of home paths/usernames inside
                         binary files (may break signed/checksummed binaries)
  --no-rename            do not rename files whose NAMES contain identity terms

FORMATS
  --keep-icc             keep ICC colour profiles in images
  --keep-credentials     do not delete .env/.netrc/ssh keys/tfstate (still regex-scrubbed)
  --mat2-pdf             also run mat2 on PDFs (lossy: re-renders pages)

OUTPUT
  --out DIR              output directory (must not exist, must not be inside target)
  --archive zip|tgz      after a PASSING audit, also produce a deterministic archive
  --archive-name NAME    top-level folder name inside the archive
  --no-audit             skip the automatic post-purge audit
  -h, --help | --version
EOF
}

# ----------------------------------------------------------------------------- args
need_arg() { [ $# -ge 2 ] && [ -n "$2" ] || { echo "error: $1 requires a value" >&2; exit 2; }; }
while [ $# -gt 0 ]; do
  case "$1" in
    --strip-git)   VCS_MODE="strip" ;;
    --rewrite-git) VCS_MODE="rewrite" ;;
    --keep-git)    VCS_MODE="keep" ;;
    --git-name)    need_arg "$@"; GIT_NAME="$2"; shift ;;
    --git-email)   need_arg "$@"; GIT_EMAIL="$2"; shift ;;
    --out)         need_arg "$@"; OUT="$2"; shift ;;
    --redact-term) need_arg "$@"; REDACT_TERMS+=("$2"); shift ;;
    --redact-file) need_arg "$@"; REDACT_FILES+=("$2"); shift ;;
    --internal-domain) need_arg "$@"; INTERNAL_DOMAINS+=("$2"); shift ;;
    --allow-email-domain) need_arg "$@"; ALLOW_EMAIL_DOMAINS+=("$2"); shift ;;
    --redact-tz-names) REDACT_TZ_NAMES=1 ;;
    --no-bare-username) NO_BARE_USERNAME=1 ;;
    --no-secrets)  NO_SECRETS=1 ;;
    --no-pii)      NO_PII=1 ;;
    --keep-text-tz) KEEP_TEXT_TZ=1 ;;
    --keep-icc)    KEEP_ICC=1 ;;
    --keep-credentials) KEEP_CREDS=1 ;;
    --mat2-pdf)    MAT2_PDF=1 ;;
    --binary-path-scrub) BINARY_PATH_SCRUB=1 ;;
    --no-rename)   NO_RENAME=1 ;;
    --archive)     need_arg "$@"; ARCHIVE_FMT="$2"; shift ;;
    --archive-name) need_arg "$@"; ARCHIVE_NAME="$2"; shift ;;
    --no-audit)    NO_AUDIT=1 ;;
    --rescrub)     need_arg "$@"; MODE="rescrub"; TARGET="$2"; shift ;;
    --package)     need_arg "$@"; MODE="package"; TARGET="$2"; shift ;;
    --dry-run)     MODE="dryrun" ;;
    -h|--help)     usage; exit 0 ;;
    --version)     echo "opsec-purge $VERSION"; exit 0 ;;
    --) shift; break ;;
    -*) echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
    *)  if [ -z "$TARGET" ]; then TARGET="$1"; else echo "error: unexpected argument: $1" >&2; exit 2; fi ;;
  esac
  shift
done
[ -z "$TARGET" ] && [ $# -gt 0 ] && TARGET="$1"
[ -n "$TARGET" ] || { usage >&2; exit 2; }
case "$ARCHIVE_FMT" in ""|zip|tgz) ;; *) echo "error: --archive must be zip or tgz" >&2; exit 2 ;; esac
if [ "$MODE" = "package" ] && [ -z "$ARCHIVE_FMT" ]; then echo "error: --package requires --archive zip|tgz" >&2; exit 2; fi

# ----------------------------------------------------------------------------- path helpers
abspath() {  # portable absolute path without requiring realpath
  if [ -d "$1" ]; then (cd "$1" && pwd -P)
  else local d b; d="$(dirname "$1")"; b="$(basename "$1")"; (cd "$d" 2>/dev/null && printf '%s/%s\n' "$(pwd -P)" "$b"); fi
}
[ -e "$TARGET" ] || { echo "error: target does not exist: $TARGET" >&2; exit 2; }
[ -L "$TARGET" ] && { echo "error: target is a symlink; pass the real path" >&2; exit 2; }
TARGET_ABS="$(abspath "$TARGET")" || { echo "error: cannot resolve $TARGET" >&2; exit 2; }
TARGET_ABS="${TARGET_ABS%/}"; [ -z "$TARGET_ABS" ] && TARGET_ABS="/"

refuse_dangerous() {
  local p="$1" home_abs=""
  [ -n "${HOME:-}" ] && [ -d "$HOME" ] && home_abs="$(cd "$HOME" && pwd -P)"
  case "$p" in
    /|/bin|/sbin|/usr|/usr/*|/etc|/etc/*|/var|/System|/System/*|/Library|/private|/private/etc|/private/var|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*|/boot|/opt|/Applications|/Volumes|/home|/Users)
      echo "error: refusing to operate on system path: $p" >&2; exit 2 ;;
  esac
  if [ -n "$home_abs" ] && [ "$p" = "$home_abs" ]; then echo "error: refusing to operate on your entire home directory" >&2; exit 2; fi
}
refuse_dangerous "$TARGET_ABS"

# ----------------------------------------------------------------------------- python
PY=""
for c in python3 python; do
  if have "$c" && "$c" -I -S -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then PY="$(command -v "$c")"; break; fi
done

WORK="$(mktemp -d 2>/dev/null || mktemp -d -t opsecpurge)" || { echo "error: mktemp failed" >&2; exit 1; }
chmod 700 "$WORK"
cleanup() { rm -rf "$WORK" 2>/dev/null || true; }
trap cleanup EXIT
trap 'echo "interrupted" >&2; exit 1' INT TERM
HELPER="$WORK/opsec_helper.py"

# ============================================================================
#  Embedded deterministic engine (python3 stdlib only).
# ============================================================================
cat >"$HELPER" <<'PYHELPER'
# opsec_helper.py -- embedded in opsec-purge/purge.sh. Python 3.8+, stdlib only.
import argparse, bz2, collections, datetime, email.utils, fnmatch, gzip, io, ipaddress, json, lzma
import os, re, shutil, stat, struct, subprocess, sys, tarfile, tempfile, types, zipfile

EPOCH = 946684800
EPOCH_DT = datetime.datetime(2000, 1, 1, tzinfo=datetime.timezone.utc)
EPOCH_ISO = b"2000-01-01T00:00:00Z"
ZIP_DT = (2000, 1, 1, 0, 0, 0)
MAX_TEXT = 64 * 1024 * 1024
MAX_UNPACK = 2 * 1024 ** 3
MAX_DEPTH = 4

REDACTIONS = collections.defaultdict(collections.Counter)
ACTIONS = collections.Counter()
WARNINGS = []
OPTS = None
SCRUB = None

def warn(msg):
    if msg not in WARNINGS:
        WARNINGS.append(msg)
        sys.stderr.write("    [engine] WARNING: %s\n" % msg)

def default_opts(**kw):
    o = dict(keep_icc=False, keep_text_tz=False, no_secrets=False, no_pii=False, keep_credentials=False,
             binary_path_scrub=False, no_rename=False, redact_tz_names=False, no_bare_username=False,
             allow_email_domain=[], terms=None, vcs_mode="strip")
    o.update(kw)
    return types.SimpleNamespace(**o)

def opts_from_env():
    j = os.environ.get("OPSEC_OPTS_JSON")
    try:
        return default_opts(**(json.loads(j) if j else {}))
    except Exception:
        return default_opts()

# --------------------------------------------------------------------------- lists
GENERIC_ACCOUNTS = {"root", "admin", "administrator", "user", "users", "ubuntu", "debian", "ec2-user", "centos",
                    "fedora", "runner", "vagrant", "pi", "guest", "test", "dev", "developer", "owner", "default",
                    "public", "shared", "nobody", "daemon", "www-data", "build", "builder", "jenkins", "docker",
                    "node", "app", "claude", "localhost", "host", "all users", "default user", "defaultapppool"}
GENERIC_HOSTS = {"localhost", "localhost.localdomain", "host", "ubuntu", "debian", "raspberrypi", "kali",
                 "macbook", "macbook-pro", "macbook-air", "imac", "mac", "linux", "desktop", "laptop", "pc"}
FILE_TLDS = {b"png", b"jpg", b"jpeg", b"gif", b"svg", b"webp", b"ico", b"bmp", b"js", b"mjs", b"cjs", b"ts", b"tsx",
             b"jsx", b"css", b"scss", b"less", b"json", b"html", b"htm", b"txt", b"py", b"rb", b"go", b"rs",
             b"java", b"kt", b"swift", b"cpp", b"hpp", b"xml", b"yml", b"yaml", b"toml", b"lock", b"map",
             b"woff", b"woff2", b"ttf", b"otf", b"pdf", b"zip", b"gz", b"tar", b"mp4", b"mov", b"mp3", b"wav",
             b"vue", b"svelte", b"php", b"sh", b"cfg", b"ini", b"log", b"csv", b"tsv", b"wasm"}
EMAIL_ALLOW = {b"example.com", b"example.org", b"example.net", b"example.invalid", b"invalid", b"test",
               b"localhost", b"example", b"domain.com", b"email.com"}
CODE_HOST_GIT = {b"github.com", b"gitlab.com", b"bitbucket.org", b"ssh.dev.azure.com", b"vs-ssh.visualstudio.com",
                 b"codeberg.org", b"git.sr.ht"}
CODE_OBJ_PREFIX = {b"self", b"this", b"cls", b"super", b"np", b"torch", b"tf", b"jnp", b"jax", b"math", b"os"}

JUNK_FILES = {".DS_Store", "Thumbs.db", "ehthumbs.db", "ehthumbs_vista.db", "desktop.ini", "Desktop.ini",
              ".directory", ".apdisk", "Icon\r", ".localized", ".netrwhist", ".viminfo", ".lesshst",
              ".bash_history", ".zsh_history", ".sh_history", ".python_history", ".node_repl_history",
              ".psql_history", ".mysql_history", ".sqlite_history", ".Rhistory", ".wget-hsts", ".coverage",
              "CLAUDE.local.md", ".com.apple.timemachine.donotpresent", ".VolumeIcon.icns"}
JUNK_GLOBS = ["*.swp", "*.swo", "*.swn", "*~", ".#*", "#*#", "~$*", ".~lock.*#", "*.lnk", "*.pyc", "*.pyo",
              "npm-debug.log*", "yarn-debug.log*", "yarn-error.log*", "*.dmp", "*.mdmp", "*.hprof", "*.crash",
              "*.ips", ".aider*", "*.sublime-workspace", ".coverage.*"]
JUNK_DIRS = {"__MACOSX", ".Spotlight-V100", ".Trashes", ".fseventsd", ".TemporaryItems", ".DocumentRevisions-V100",
             ".AppleDB", ".AppleDesktop", ".AppleDouble", "Network Trash Folder", "Temporary Items", ".vscode",
             ".idea", ".vs", ".history", ".ipynb_checkpoints", "__pycache__", ".pytest_cache", ".mypy_cache",
             ".ruff_cache", ".tox", ".nox", ".eggs", ".cache", ".sass-cache", ".parcel-cache", ".terraform",
             ".vagrant", ".gradle", ".settings", ".fleet", "$RECYCLE.BIN", "System Volume Information"}
VCS_DIRS = {".git", ".hg", ".svn", ".bzr", "_darcs", "CVS"}
CRED_FILES = {".netrc", "_netrc", ".pgpass", ".git-credentials", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
              "id_ecdsa_sk", "id_ed25519_sk", ".terraformrc", "terraform.rc", ".env"}
CRED_GLOBS = ["*.p12", "*.pfx", "*.ppk", "*.tfstate", "*.tfstate.backup", ".env.*"]
CRED_KEEP = {".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults", ".env.schema"}
CRED_DIRS = {".ssh", ".gnupg", ".aws", ".kube", ".azure", ".docker"}

OOXML_EXT = {"docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xltm", "xlsb", "pptx", "pptm", "potx",
             "potm", "ppsx", "ppsm", "vsdx", "vsdm"}
ODF_EXT = {"odt", "ods", "odp", "odg", "odf", "ott", "ots", "otp", "otg"}
PACKAGE_EXT = {"jar", "war", "ear", "apk", "aab", "ipa", "whl", "egg", "nupkg", "vsix", "xpi", "crx", "appx",
               "msix", "aar", "kmz", "sketch", "fig"}
TAR_SUFFIXES = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tbz", ".tar.xz", ".txz")
JPEG_EXT = {"jpg", "jpeg", "jpe", "jfif"}
OPAQUE_EXT = {"heic", "heif", "avif", "tif", "tiff", "dng", "cr2", "cr3", "nef", "arw", "orf", "rw2", "raf",
              "psd", "mp4", "mov", "m4v", "m4a", "3gp", "mkv", "webm", "avi", "mp3", "flac", "wav", "aiff",
              "7z", "rar", "dmg", "iso", "msg", "doc", "xls", "ppt", "sqlite", "db"}

# --------------------------------------------------------------------------- utils
def ext_of(name):
    n = name.lower()
    for s in TAR_SUFFIXES:
        if n.endswith(s):
            return s.lstrip(".")
    return n.rsplit(".", 1)[-1] if "." in n else ""

def write_atomic(path, data):
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix=".opsec-", dir=d)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        try:
            os.chmod(tmp, stat.S_IMODE(os.lstat(path).st_mode))
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

def rmtree_any(p):
    try:
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p)
        else:
            os.unlink(p)
        return True
    except OSError as e:
        warn("could not remove %s: %s" % (p, e))
        return False

def classify(data):
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "utf16"
    head = data[:65536]
    if b"\x00" in head:
        return "binary"
    try:
        head.decode("utf-8")
        return "text"
    except UnicodeDecodeError as e:
        if e.start >= len(head) - 4:
            return "text"
    ctrl = sum(1 for b in head if b < 9 or 13 < b < 32)
    return "binary" if ctrl > len(head) * 0.02 else "text"

def is_appledouble(path):
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x00\x05\x16\x07"
    except OSError:
        return False

# --------------------------------------------------------------------------- terms
def load_terms(path):
    t = collections.defaultdict(list)
    if path and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.rstrip("\r\n")
                if "\t" not in line:
                    continue
                k, v = line.split("\t", 1)
                v = v.strip()
                if v and v not in t[k]:
                    t[k].append(v)
    return t

# --------------------------------------------------------------------------- scrubber
MONTHS = {b"Jan": 1, b"Feb": 2, b"Mar": 3, b"Apr": 4, b"May": 5, b"Jun": 6, b"Jul": 7, b"Aug": 8,
          b"Sep": 9, b"Oct": 10, b"Nov": 11, b"Dec": 12}
DOC4 = ["192.0.2.%d" % i for i in range(1, 255)] + ["198.51.100.%d" % i for i in range(1, 255)] + \
       ["203.0.113.%d" % i for i in range(1, 255)]
PRIV4 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                            "169.254.0.0/16")]
GENERIC_CIDRS = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
                 "127.0.0.0/8", "0.0.0.0/0", "0.0.0.0/8"}
PATH_LB = rb"(?:^|(?<=[\s\"'`=(\[{,;<>|@])|(?<=file://)|(?<=/mnt/[a-z])|(?<=[A-Za-z]:))"
IDENTITY_RULES = {"redact_term", "full_name", "git_name", "git_email", "username", "hostname", "internal_domain"}

def _utc_from(y, mo, d, h, mi, s, sign, oh, om):
    off = datetime.timedelta(hours=oh, minutes=om)
    if sign in (b"-", "-"):
        off = -off
    t = datetime.datetime(y, mo, d, h, mi, s, tzinfo=datetime.timezone(off))
    return t.astimezone(datetime.timezone.utc)

class Scrubber:
    def __init__(self, terms, opts):
        self.o = opts
        self.rules = []
        self.ipmap, self.ip6map, self.macmap = {}, {}, {}
        self.hits = collections.Counter()
        self.literals_for_binary = []
        R = self._rule
        t = terms
        # ---- 1. secrets (always first, before anything can partially rewrite them)
        if not opts.no_secrets:
            R("private_key", rb"-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY(?: BLOCK)?-----.*?-----END \1PRIVATE KEY(?: BLOCK)?-----",
              lambda m: b"-----BEGIN " + m.group(1) + b"PRIVATE KEY-----\nREDACTED_PRIVATE_KEY\n-----END " + m.group(1) + b"PRIVATE KEY-----"
              if b"REDACTED_PRIVATE_KEY" not in m.group(0) else m.group(0), re.S)
            simple = [
                ("aws_access_key_id", rb"(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA|A3T[A-Z0-9])[A-Z0-9]{16}(?![A-Z0-9])"),
                ("github_token", rb"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
                ("gitlab_token", rb"\bglpat-[A-Za-z0-9_-]{20,}"),
                ("slack_token", rb"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
                ("slack_webhook", rb"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+"),
                ("discord_webhook", rb"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"),
                ("stripe_key", rb"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}"),
                ("google_api_key", rb"\bAIza[0-9A-Za-z_-]{35}"),
                ("google_oauth_token", rb"\bya29\.[0-9A-Za-z_-]{20,}"),
                ("anthropic_key", rb"\bsk-ant-[A-Za-z0-9_-]{20,}"),
                ("openai_key", rb"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}"),
                ("huggingface_token", rb"\bhf_[A-Za-z0-9]{30,}"),
                ("npm_token", rb"\bnpm_[A-Za-z0-9]{36}\b"),
                ("pypi_token", rb"\bpypi-[A-Za-z0-9_-]{50,}"),
                ("sendgrid_key", rb"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),
                ("twilio_key", rb"\bSK[0-9a-fA-F]{32}\b"),
                ("mailgun_key", rb"\bkey-[0-9a-f]{32}\b"),
                ("shopify_token", rb"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b"),
                ("digitalocean_token", rb"\bdo[opr]_v1_[a-f0-9]{64}\b"),
                ("telegram_bot_token", rb"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"),
                ("jwt", rb"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
            ]
            for name, pat in simple:
                R(name, pat, (lambda nm: lambda m: b"REDACTED_" + nm.upper().encode())(name))
            R("aws_secret_access_key", rb"(?i)(aws_?secret_?(?:access_?)?key[\"']?\s*[:=]\s*[\"']?)([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
              lambda m: m.group(1) + b"REDACTED_AWS_SECRET")
            R("azure_storage_key", rb"(AccountKey=)([A-Za-z0-9+/=]{40,})", lambda m: m.group(1) + b"REDACTED")
            R("npm_authtoken", rb"(_authToken\s*=\s*)(?!REDACTED)(\S+)", lambda m: m.group(1) + b"REDACTED")
            R("url_credentials", rb"(\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}://)([^/\s:@'\"<>]{1,128}):([^/\s@'\"<>]{1,256})@",
              lambda m: m.group(0) if m.group(3) in (b"REDACTED", b"") or m.group(3).startswith(b"$") else m.group(1) + b"REDACTED:REDACTED@")
            R("secret_assignment",
              rb"(?i)((?:password|passwd|pwd|secret|client_secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|bearer|token|private[_-]?key)[\"']?\s*[:=]\s*)([\"'])([^\"'\s]{6,})\2",
              lambda m: m.group(0) if m.group(3).startswith(b"REDACTED") or m.group(3).startswith(b"${") or m.group(3).startswith(b"{{")
              else m.group(1) + m.group(2) + b"REDACTED" + m.group(2))
            R("env_secret_line",
              rb"(?m)^(\s*(?:export\s+)?[A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL)[A-Za-z0-9_]*\s*=\s*)([^\s#'\"$<{][^\s#]{5,})",
              lambda m: m.group(0) if m.group(2).startswith(b"REDACTED") else m.group(1) + b"REDACTED")
            R("bearer_header", rb"(?i)(Authorization:\s*(?:Bearer|Basic|Token)\s+)(?!REDACTED)([A-Za-z0-9._~+/=-]{12,})",
              lambda m: m.group(1) + b"REDACTED")
        # ---- 2. user-supplied redact terms (substring, case-insensitive)
        for v in t.get("term", []):
            if len(v) >= 3:
                b = v.encode("utf-8")
                R("redact_term", re.escape(b), lambda m: b"REDACTED", re.I)
                self.literals_for_binary.append(b)
        # ---- 3. identity: git email, generic emails
        for v in t.get("gitemail", []):
            R("git_email", re.escape(v.encode()), lambda m: b"anonymous@example.invalid", re.I)
        if not opts.no_pii:
            allow = set(EMAIL_ALLOW) | {d.lower().encode() for d in (opts.allow_email_domain or [])}
            def _email(m):
                local, dom, tld = m.group(1), m.group(2).lower(), m.group(3).lower()
                if local.startswith(b"REDACTED"):
                    return m.group(0)
                ctx = m.string[max(0, m.start() - 64):m.start()]
                k = ctx.rfind(b"://")
                if k >= 0 and not re.search(rb"[/\s\"'<>]", ctx[k + 3:]):
                    return b"user@" + m.group(2)      # URL userinfo: keep host, drop the account name
                if tld in FILE_TLDS or dom.split(b".")[0] in CODE_OBJ_PREFIX:
                    return m.group(0)
                if any(dom == a or dom.endswith(b"." + a) for a in allow):
                    return m.group(0)
                if local.lower() == b"git" and dom in CODE_HOST_GIT:
                    return m.group(0)
                if dom == b"example.invalid" or dom.endswith(b".example"):
                    return m.group(0)
                return b"redacted@example.invalid"
            R("email", rb"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64})@((?:[A-Za-z0-9-]{1,63}\.)+([A-Za-z]{2,24}))(?![A-Za-z0-9-])", _email)
        # ---- 4. home directories, temp dirs, cloud-sync folder names
        def _home(prefix_repl):
            def f(m):
                name = m.group(2)
                if name.lower().decode("utf-8", "replace") in GENERIC_ACCOUNTS:
                    return m.group(0)
                return m.group(1) + prefix_repl
            return f
        R("home_path_macos", PATH_LB + rb"(/Users/)([^/\s\"'`<>:;,|\\)\]}]+)", _home(b"user"), re.M)
        R("home_path_linux", PATH_LB + rb"(/(?:var/)?home/)([^/\s\"'`<>:;,|\\)\]}]+)", _home(b"user"), re.M)
        R("home_path_windows", rb"(?i)((?:\b[a-z]:|%SystemDrive%|%HOMEDRIVE%)(?:\\{1,4}|/)Users(?:\\{1,4}|/))([^\\/\r\n\"'<>|:*?]+(?=[\\/])|[^\\/\r\n\"'<>|:*?\s]+)",
          _home(b"user"))
        R("home_path_urlenc", rb"(?i)(%2FUsers%2F|%2Fhome%2F)([^%/\s\"'&]+)", _home(b"user"))
        R("macos_tmpdir", rb"(?:/private)?/var/folders/[A-Za-z0-9_+-]{2}/[A-Za-z0-9_+-]{8,48}/[TCX]/", lambda m: b"/tmp/")
        R("cloud_sync_name", rb"(OneDrive) - [^\\/\r\n\"'<>]+?(?=[\\/])|(OneDrive|GoogleDrive|Dropbox|Box)-[^\\/\r\n\"'<>]+?(?=[\\/])|(Dropbox) \([^)\r\n]+\)",
          lambda m: m.group(1) or m.group(2) or m.group(3))
        # ---- 5. identity literals
        for v in t.get("fullname", []) + t.get("gitname", []):
            toks = [x for x in re.split(r"[\s._,-]+", v) if x]
            if len(toks) >= 2:
                pat = rb"[ ._-]?".join(re.escape(x.encode()) for x in toks)
                R("full_name", rb"(?<![A-Za-z0-9])" + pat + rb"(?![A-Za-z0-9])", lambda m: b"Anonymous", re.I)
                R("full_name", rb"(?<![A-Za-z0-9])" + re.escape(toks[-1].encode()) + rb",\s*" + re.escape(toks[0].encode()) + rb"(?![A-Za-z0-9])",
                  lambda m: b"Anonymous", re.I)
                self.literals_for_binary.append(v.encode())
            elif len(toks) == 1 and len(toks[0]) >= 4 and toks[0].lower() not in GENERIC_ACCOUNTS:
                R("full_name", rb"(?<![A-Za-z0-9])" + re.escape(toks[0].encode()) + rb"(?![A-Za-z0-9])", lambda m: b"Anonymous")
        for v in t.get("host", []):
            if len(v) >= 3 and v.lower() not in GENERIC_HOSTS:
                R("hostname", rb"(?<![A-Za-z0-9-])" + re.escape(v.encode()) + rb"(?:\.local)?(?![A-Za-z0-9-])", lambda m: b"host", re.I)
                self.literals_for_binary.append(v.encode())
        for v in t.get("user", []):
            if v.lower() in GENERIC_ACCOUNTS:
                continue
            self.literals_for_binary.append(v.encode())
            if len(v) >= 4 and not opts.no_bare_username:
                R("username", rb"(?<![A-Za-z0-9])" + re.escape(v.encode()) + rb"(?![A-Za-z0-9])", lambda m: b"user")
        for d in t.get("domain", []):
            d = d.strip(".").lower()
            if d.count(".") >= 1 or d in ("corp", "lan", "intranet", "internal"):
                R("internal_domain", rb"(?i)(?<![A-Za-z0-9-])((?:[A-Za-z0-9-]+\.)*)" + re.escape(d.encode()) + rb"(?![A-Za-z0-9-])",
                  lambda m: m.group(1) + b"internal.example")
        R("mdns_hostname", rb"(?i)(?<![A-Za-z0-9.-])[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+\.local(?![A-Za-z0-9-])", lambda m: b"host.local")
        R("device_hostname", rb"(?<![A-Za-z0-9-])[A-Za-z0-9]+(?:(?:'|\xe2\x80\x99)s[ -]|s?-)(?:MacBook(?:[ -](?:Pro|Air))?|iMac(?:[ -]Pro)?|Mac[ -](?:mini|Studio|Pro)|iPhone|iPad|ThinkPad|Surface|XPS|Galaxy|Pixel)(?:[ -]\(?\d+\)?)?(?![A-Za-z0-9-])",
          lambda m: b"host")
        R("windows_default_hostname", rb"\b(?:DESKTOP|LAPTOP|WIN)-[A-Z0-9]{7,8}\b", lambda m: b"host")
        INTERNAL_LABELS = {b"internal", b"corp", b"intranet", b"lan", b"localdomain", b"local", b"private", b"intra", b"ad"}
        def _urlhost(m):
            labels = m.group(2).lower().split(b".")
            if labels[-2:] == [b"internal", b"example"]:
                return m.group(0)
            if labels[-1] in INTERNAL_LABELS or (len(labels) > 2 and set(labels[:-2]) & INTERNAL_LABELS) or m.group(2).lower().endswith(b".home.arpa"):
                return m.group(1) + b"host.internal.example"
            return m.group(0)
        R("internal_url_host", rb"(?i)(://(?:[^/\s@\"'<>]*@)?)([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?=[:/\s\"'<>)?#]|$)", _urlhost, re.M)
        # ---- 6. network identifiers
        R("ipv4_private", rb"(?<![0-9A-Za-z.])((?:\d{1,3}\.){3}\d{1,3})(?:(/)(\d{1,2}))?(?![0-9A-Za-z]|\.\d)", self._ip4)
        R("ipv6_identifying", rb"(?i)(?<![0-9a-f:])((?:[0-9a-f]{1,4})?(?::[0-9a-f]{0,4}){2,7})(%[A-Za-z0-9._-]+)?(?![0-9a-f:])", self._ip6)
        R("mac_address", rb"(?<![0-9A-Fa-f:-])([0-9A-Fa-f]{2})([:-])((?:[0-9A-Fa-f]{2}\2){4}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:-])", self._mac)
        R("aws_account_id", rb"(arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:)(?!123456789012)(\d{12})(?=:)", lambda m: m.group(1) + b"123456789012")
        R("aws_account_id", rb"(?<!\d)(?!123456789012)(\d{12})(\.dkr\.ecr\.)", lambda m: b"123456789012" + m.group(2))
        # ---- 7. phone numbers
        if not opts.no_pii:
            def _e164(m):
                n = sum(c.isdigit() for c in m.group(0).decode())
                return b"+1-555-555-0100" if 8 <= n <= 15 and b"555-0100" not in m.group(0) else m.group(0)
            R("phone", rb"(?<![\w+/=.#-])\+\d{1,3}(?:[ .-]?\(?\d{1,4}\)?){1,4}[ .-]?\d{2,4}(?![\w-])", _e164)
            def _nanp(m):
                digits = re.sub(rb"\D", b"", m.group(0))
                if digits[0:1] in (b"0", b"1") or digits[3:4] in (b"0", b"1") or digits[3:6] == b"555":
                    return m.group(0)
                return b"555-555-0100"
            R("phone", rb"(?<![\w.+-])\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?![\w-])", _nanp)
        # ---- 8. timezone-bearing timestamps in text -> UTC (preserves the instant, removes the offset)
        if not opts.keep_text_tz:
            R("tz_timestamp_iso", rb"(?<![\d])(\d{4})-(\d{2})-(\d{2})([T ])(\d{2}):(\d{2})(?::(\d{2}))?(\.\d{1,9})?( ?)([+-])(\d{2}):?(\d{2})(?![\d:])", self._iso)
            R("tz_timestamp_rfc2822", rb"\b(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), )?(\d{1,2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{4}) (\d{2}):(\d{2})(?::(\d{2}))? ([+-])(\d{2})(\d{2})\b", self._rfc2822)
            R("tz_timestamp_gitlog", rb"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\d{4}) ([+-])(\d{2})(\d{2})\b", self._gitlog)
            R("tz_timestamp_clf", rb"\[(\d{2})/(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})\]", self._clf)
            R("tz_timestamp_pdf", rb"D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})([+-])(\d{2})'(\d{2})'?", self._pdfdate)
        if opts.redact_tz_names:
            R("iana_tz_name", rb"\b(?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific)/[A-Z][A-Za-z_+-]+(?:/[A-Z][A-Za-z_+-]+)?\b",
              lambda m: b"Etc/UTC")

    # -- rule plumbing
    def _rule(self, name, pattern, fn, flags=0):
        rx = re.compile(pattern, flags)
        def w(m, _fn=fn, _name=name):
            r = _fn(m)
            if r != m.group(0):
                self.hits[_name] += 1
            return r
        self.rules.append((name, rx, w))

    def _ip4(self, m):
        s = m.group(1).decode()
        try:
            ip = ipaddress.IPv4Address(s)
        except ValueError:
            return m.group(0)
        if not any(ip in n for n in PRIV4):
            return m.group(0)
        if m.group(3) is not None:
            if "%s/%d" % (s, int(m.group(3))) in GENERIC_CIDRS:
                return m.group(0)
            return b"192.0.2.0/24"
        if s not in self.ipmap:
            self.ipmap[s] = DOC4[len(self.ipmap) % len(DOC4)]
        return self.ipmap[s].encode()

    def _ip6(self, m):
        s = m.group(1).decode()
        if s.count(":") < 2:
            return m.group(0)
        try:
            ip = ipaddress.IPv6Address(s)
        except ValueError:
            return m.group(0)
        p = ip.packed
        eui64 = p[11:13] == b"\xff\xfe"
        if not (ip.is_link_local or ip in ipaddress.ip_network("fc00::/7") or eui64):
            return m.group(0)
        if ip in ipaddress.ip_network("2001:db8::/32"):
            return m.group(0)
        if s not in self.ip6map:
            self.ip6map[s] = "2001:db8::%x" % (len(self.ip6map) + 1)
        return self.ip6map[s].encode()

    def _mac(self, m):
        full = m.group(0)
        sep = m.group(2)
        octs = full.split(sep)
        lo = full.lower()
        if lo.replace(sep, b"") in (b"000000000000", b"ffffffffffff") or lo.startswith(b"00" + sep + b"00" + sep + b"5e" + sep + b"00" + sep + b"53"):
            return full
        if int(octs[0], 16) & 1:   # multicast/group address: generic, not a host identifier
            return full
        key = lo.replace(b"-", b":")
        if key not in self.macmap:
            self.macmap[key] = (len(self.macmap) % 255) + 1
        r = (b"00" + sep + b"00" + sep + b"5e" + sep + b"00" + sep + b"53" + sep + (b"%02x" % self.macmap[key]))
        return r.upper() if full.isupper() else r

    def _iso(self, m):
        try:
            y, mo, d, h, mi = (int(m.group(i)) for i in (1, 2, 3, 5, 6))
            s = int(m.group(7) or 0)
            oh, om = int(m.group(11)), int(m.group(12))
            if oh > 14 or om not in (0, 15, 30, 45):
                return m.group(0)
            if m.group(4) == b" " and m.group(7) is None:   # "10:00-12:00" could be a time range
                return m.group(0)
            u = _utc_from(y, mo, d, h, mi, s, m.group(10), oh, om)
        except (ValueError, OverflowError):
            return m.group(0)
        out = u.strftime("%Y-%m-%d").encode() + m.group(4) + u.strftime("%H:%M").encode()
        if m.group(7) is not None:
            out += u.strftime(":%S").encode()
        if m.group(8):
            out += m.group(8)
        return out + b"Z"

    def _rfc2822(self, m):
        if m.group(8) == b"00" and m.group(9) == b"00":
            return m.group(0)
        try:
            u = _utc_from(int(m.group(3)), MONTHS[m.group(2)], int(m.group(1)), int(m.group(4)), int(m.group(5)),
                          int(m.group(6) or 0), m.group(7), int(m.group(8)), int(m.group(9)))
        except (ValueError, OverflowError):
            return m.group(0)
        return email.utils.format_datetime(u).encode().replace(b"-0000", b"+0000")

    def _gitlog(self, m):
        if m.group(8) == b"00" and m.group(9) == b"00":
            return m.group(0)
        try:
            u = _utc_from(int(m.group(6)), MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)),
                          int(m.group(5)), m.group(7), int(m.group(8)), int(m.group(9)))
        except (ValueError, OverflowError):
            return m.group(0)
        return (u.strftime("%a %b ") + str(u.day) + u.strftime(" %H:%M:%S %Y") + " +0000").encode()

    def _clf(self, m):
        if m.group(8) == b"00" and m.group(9) == b"00":
            return m.group(0)
        try:
            u = _utc_from(int(m.group(3)), MONTHS[m.group(2)], int(m.group(1)), int(m.group(4)), int(m.group(5)),
                          int(m.group(6)), m.group(7), int(m.group(8)), int(m.group(9)))
        except (ValueError, OverflowError):
            return m.group(0)
        return u.strftime("[%d/%b/%Y:%H:%M:%S +0000]").encode()

    def _pdfdate(self, m):
        try:
            u = _utc_from(*(int(m.group(i)) for i in range(1, 7)), m.group(7), int(m.group(8)), int(m.group(9)))
        except (ValueError, OverflowError):
            return m.group(0)
        return u.strftime("D:%Y%m%d%H%M%SZ").encode()

    # -- public API
    def scrub(self, data, label, only=None):
        self.hits = collections.Counter()
        for name, rx, fn in self.rules:
            if only is not None and name not in only:
                continue
            data = rx.sub(fn, data)
        if label is not None:
            for k, v in self.hits.items():
                REDACTIONS[label][k] += v
        return data

    def scrub_text_bytes(self, data, label):
        kind = classify(data)
        if kind == "utf16":
            le = data[:2] == b"\xff\xfe"
            try:
                txt = data[2:].decode("utf-16-le" if le else "utf-16-be")
            except UnicodeDecodeError:
                return data
            new = self.scrub(txt.encode("utf-8"), label).decode("utf-8", "surrogateescape")
            return data[:2] + new.encode("utf-16-le" if le else "utf-16-be")
        if kind == "text":
            return self.scrub(data, label)
        if self.o.binary_path_scrub:
            return self.scrub_binary_same_length(data, label)
        return data

    def scrub_binary_same_length(self, data, label):
        n = 0
        def mask(m):
            return m.group(1) + b"x" * len(m.group(2))
        for pat in (rb"(/Users/)([A-Za-z0-9._-]{2,64})", rb"(/home/)([A-Za-z0-9._-]{2,64})",
                    rb"(?i)([a-z]:\\Users\\)([A-Za-z0-9._ -]{2,64}?)(?=\\)"):
            def mk(m):
                if m.group(2).lower().decode("utf-8", "replace") in GENERIC_ACCOUNTS:
                    return m.group(0)
                return mask(m)
            data, k = re.subn(pat, mk, data)
            n += k
        for lit in self.literals_for_binary:
            for enc in (lit, lit.decode("utf-8", "ignore").encode("utf-16-le")):
                if len(enc) >= 4:
                    data, k = re.subn(re.escape(enc), lambda m: (b"x" * len(m.group(0))) if enc == lit else ("x" * (len(m.group(0)) // 2)).encode("utf-16-le"), data, flags=re.I)
                    n += k
        if n and label is not None:
            REDACTIONS[label]["binary_same_length"] += n
        return data

def get_scrubber():
    global SCRUB, OPTS
    if SCRUB is None:
        OPTS = OPTS or opts_from_env()
        SCRUB = Scrubber(load_terms(os.environ.get("OPSEC_TERMS")), OPTS)
    return SCRUB

# --------------------------------------------------------------------------- images (stdlib)
def _jpeg_orientation(app1):
    try:
        if not app1.startswith(b"Exif\x00\x00"):
            return None
        t = app1[6:]
        e = "<" if t[:2] == b"II" else ">"
        off = struct.unpack(e + "I", t[4:8])[0]
        cnt = struct.unpack(e + "H", t[off:off + 2])[0]
        for i in range(cnt):
            p = off + 2 + 12 * i
            tag, typ = struct.unpack(e + "HH", t[p:p + 4])
            if tag == 0x0112 and typ == 3:
                v = struct.unpack(e + "H", t[p + 8:p + 10])[0]
                return v if 1 <= v <= 8 else None
    except (struct.error, IndexError):
        return None
    return None

def _min_exif(orientation):
    payload = (b"Exif\x00\x00MM\x00\x2a\x00\x00\x00\x08" + struct.pack(">H", 1) +
               struct.pack(">HHI", 0x0112, 3, 1) + struct.pack(">HH", orientation, 0) + struct.pack(">I", 0))
    return b"\xff\xe1" + struct.pack(">H", len(payload) + 2) + payload

def strip_jpeg(data, keep_icc=False):
    """Rebuild a JPEG keeping only decode-critical segments (+ minimal Orientation-only EXIF)."""
    if not data.startswith(b"\xff\xd8"):
        return None
    n, i = len(data), 2
    head, body, orientation, changed = [], [], None, False
    while i < n:
        if data[i] != 0xFF:
            return None
        while i < n and data[i] == 0xFF:
            i += 1
        if i >= n:
            return None
        mk = data[i]
        i += 1
        if mk == 0xD9:
            body.append(b"\xff\xd9")
            if i < n:
                changed = True          # trailing data after EOI (MPF images, vendor trailers)
            break
        if mk == 0x01 or 0xD0 <= mk <= 0xD7:
            body.append(bytes([0xFF, mk]))
            continue
        if i + 2 > n:
            return None
        ln = struct.unpack(">H", data[i:i + 2])[0]
        seg = data[i + 2:i + ln]
        full = b"\xff" + bytes([mk]) + data[i:i + ln]
        i += ln
        if mk == 0xDA:   # start of scan: copy entropy-coded data up to the next real marker
            j = i
            while True:
                j = data.find(b"\xff", j)
                if j < 0 or j + 1 >= n:
                    j = n
                    break
                nx = data[j + 1]
                if nx == 0x00 or 0xD0 <= nx <= 0xD7 or nx == 0xFF:
                    j += 1 if nx == 0xFF else 2
                    continue
                break
            body.append(full + data[i:j])
            i = j
            continue
        if mk == 0xE0:                      # APP0: keep JFIF density, drop thumbnails / JFXX
            if seg.startswith(b"JFIF\x00") and len(seg) >= 14:
                jf = b"JFIF\x00" + seg[5:7] + seg[7:12] + b"\x00\x00"
                head.append(b"\xff\xe0" + struct.pack(">H", len(jf) + 2) + jf)
                changed |= (jf != seg)
            else:
                changed = True
            continue
        if mk == 0xE1:                      # APP1: EXIF / XMP / extended XMP
            o = _jpeg_orientation(seg)
            if o:
                orientation = o
            changed = True
            continue
        if mk == 0xE2 and keep_icc and seg.startswith(b"ICC_PROFILE\x00"):
            body.append(full)
            continue
        if mk == 0xEE and seg.startswith(b"Adobe"):   # APP14 Adobe: colour transform flag only, needed to decode
            body.append(full)
            continue
        if 0xE2 <= mk <= 0xEF or mk == 0xFE:          # other APPn (ICC, MPF, IPTC, Photoshop, Ducky...) and COM
            changed = True
            continue
        body.append(full)
    if not changed:
        return None
    out = b"\xff\xd8" + b"".join(head)
    if orientation and orientation != 1:
        out += _min_exif(orientation)
    return out + b"".join(body)

PNG_KEEP = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"sBIT", b"bKGD", b"pHYs",
            b"hIST", b"sPLT", b"acTL", b"fcTL", b"fdAT", b"cICP", b"mDCV", b"cLLi"}

def strip_png(data, keep_icc=False):
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    out, i, n, changed = [data[:8]], 8, len(data), False
    while i + 8 <= n:
        ln = struct.unpack(">I", data[i:i + 4])[0]
        typ = data[i + 4:i + 8]
        chunk = data[i:i + 12 + ln]
        i += 12 + ln
        if typ in PNG_KEEP or (typ == b"iCCP" and keep_icc):
            out.append(chunk)
        else:
            changed = True
        if typ == b"IEND":
            if i < n:
                changed = True
            break
    return b"".join(out) if changed else None

def strip_webp(data, keep_icc=False):
    if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return None
    i, n, chunks, changed = 12, len(data), [], False
    while i + 8 <= n:
        fourcc = data[i:i + 4]
        ln = struct.unpack("<I", data[i + 4:i + 8])[0]
        chunk = data[i:i + 8 + ln + (ln & 1)]
        i += 8 + ln + (ln & 1)
        if fourcc in (b"EXIF", b"XMP ") or (fourcc == b"ICCP" and not keep_icc):
            changed = True
            continue
        if fourcc not in (b"VP8 ", b"VP8L", b"VP8X", b"ALPH", b"ANIM", b"ANMF", b"ICCP"):
            changed = True
            continue
        chunks.append(bytearray(chunk))
    if not changed:
        return None
    for c in chunks:
        if bytes(c[:4]) == b"VP8X":
            c[8] &= ~(0x08 | 0x04 | (0 if keep_icc else 0x20)) & 0xFF
    body = b"WEBP" + b"".join(bytes(c) for c in chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body

def strip_gif(data):
    if data[:6] not in (b"GIF87a", b"GIF89a") or len(data) < 13:
        return None
    try:
        flags = data[10]
        i = 13 + (3 * (2 << (flags & 7)) if flags & 0x80 else 0)
        out, changed, n = [data[:i]], False, len(data)
        def subblocks(j):
            while True:
                sz = data[j]
                j += 1
                if sz == 0:
                    return j
                j += sz
        while i < n:
            b = data[i]
            if b == 0x3B:
                out.append(b"\x3b")
                changed |= (i + 1 < n)
                break
            if b == 0x2C:
                lf = data[i + 9]
                j = i + 10 + (3 * (2 << (lf & 7)) if lf & 0x80 else 0)
                j = subblocks(j + 1)
                out.append(data[i:j])
                i = j
            elif b == 0x21:
                label = data[i + 1]
                j = subblocks(i + 2)
                blk = data[i:j]
                if label == 0xFE:
                    changed = True
                elif label == 0xFF and blk[3:14] not in (b"NETSCAPE2.0", b"ANIMEXTS1.0"):
                    changed = True
                else:
                    out.append(blk)
                i = j
            else:
                return None
        return b"".join(out) if changed else None
    except IndexError:
        return None

def strip_image_bytes(data, ext=None):
    k = OPTS.keep_icc if OPTS else False
    if data.startswith(b"\xff\xd8"):
        return strip_jpeg(data, k)
    if data.startswith(b"\x89PNG"):
        return strip_png(data, k)
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return strip_webp(data, k)
    if data[:4] == b"GIF8":
        return strip_gif(data)
    return None

# --------------------------------------------------------------------------- QuickTime / MP4 (stdlib, length-preserving)
QT_EXT = {"mp4", "mov", "m4v", "m4a", "3gp", "3g2"}
XMP_UUID = bytes.fromhex("BE7ACFCB97A942E89C71999491E3AFAC")

def _qt_atoms(buf, start, end):
    i = start
    while i + 8 <= end:
        size = struct.unpack(">I", buf[i:i + 4])[0]
        typ = bytes(buf[i + 4:i + 8])
        hdr = 8
        if size == 1:
            if i + 16 > end:
                return
            size = struct.unpack(">Q", buf[i + 8:i + 16])[0]
            hdr = 16
        elif size == 0:
            size = end - i
        if size < hdr or i + size > end:
            return
        yield i, size, hdr, typ
        i += size

def strip_quicktime(data):
    """Neutralise metadata atoms in place: retype to 'free' and zero their payload; zero creation/modification
    dates in mvhd/tkhd/mdhd; drop timed-metadata ('meta' handler) tracks. No size or offset changes, so chunk
    offsets (stco/co64) stay valid even for fast-start files."""
    if data[4:8] != b"ftyp":
        return None
    buf = bytearray(data)
    state = {"changed": False, "orphan": False}

    def kill(i, size, hdr):
        buf[i + 4:i + 8] = b"free"
        buf[i + hdr:i + size] = bytes(size - hdr)
        state["changed"] = True

    def zero_dates(i, size, hdr):
        v = buf[i + hdr]
        o = i + hdr + 4
        n = 8 if v == 1 else 4
        if o + 2 * n <= i + size and any(buf[o:o + 2 * n]):
            buf[o:o + 2 * n] = bytes(2 * n)
            state["changed"] = True

    def handler_of(trak_i, trak_size, trak_hdr):
        for i, size, hdr, typ in _qt_atoms(buf, trak_i + trak_hdr, trak_i + trak_size):
            if typ == b"mdia":
                for j, s2, h2, t2 in _qt_atoms(buf, i + hdr, i + size):
                    if t2 == b"hdlr":
                        return bytes(buf[j + h2 + 8:j + h2 + 12])
        return None

    def walk(start, end, level):
        for i, size, hdr, typ in list(_qt_atoms(buf, start, end)):
            if typ in (b"udta", b"meta") and level in ("moov", "trak") or (typ == b"uuid" and (level == "moov" or bytes(buf[i + hdr:i + hdr + 16]) == XMP_UUID)):
                kill(i, size, hdr)
            elif typ in (b"mvhd", b"tkhd", b"mdhd"):
                zero_dates(i, size, hdr)
            elif typ == b"moov":
                walk(i + hdr, i + size, "moov")
            elif typ == b"trak":
                if handler_of(i, size, hdr) == b"meta":
                    kill(i, size, hdr)
                    state["orphan"] = True
                else:
                    walk(i + hdr, i + size, "trak")
            elif typ == b"mdia":
                walk(i + hdr, i + size, "mdia")
    walk(0, len(buf), "top")
    if state["orphan"]:
        warn("timed-metadata track removed; its samples remain unreferenced inside mdat -- use ffmpeg for a full remux")
    return bytes(buf) if state["changed"] else None

# --------------------------------------------------------------------------- PDF
PDF_MARKUP = rb"/Subtype\s*/(?:Text|FreeText|Line|Square|Circle|Polygon|PolyLine|Highlight|Underline|Squiggly|StrikeOut|Stamp|Caret|Ink|Popup|FileAttachment|Sound|Redact)\b"

def _pdf_edit_qdf(b):
    b = re.sub(rb"/Info\s+\d+\s+\d+\s+R", b"", b)
    b = re.sub(rb"/Metadata\s+\d+\s+\d+\s+R", b"", b)
    b = re.sub(rb"/PieceInfo\s+\d+\s+\d+\s+R", b"", b)
    b = re.sub(rb"/LastModified\s*(?:\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]*>)", b"", b)
    b = re.sub(rb"(/(?:CreationDate|ModDate|M)\s*)\(D:[^)]*\)", rb"\1(D:20000101000000Z)", b)
    def obj(m):
        head, rest = m.group(2), b""
        k = head.find(b"\nstream")
        if k >= 0:
            head, rest = head[:k], head[k:]
        if b"/Annot" in head and re.search(PDF_MARKUP, head):
            head = re.sub(rb"/T\s*\((?:\\.|[^\\)])*\)", b"/T (Author)", head)
            head = re.sub(rb"/T\s*<[0-9A-Fa-f\s]*>", b"/T (Author)", head)
        return m.group(1) + head + rest + m.group(3)
    b = re.sub(rb"(\n\d+ \d+ obj\n)(.*?)(\nendobj)", obj, b, flags=re.S)
    def js(m):
        new = strip_jpeg(m.group(2), OPTS.keep_icc if OPTS else False)
        return m.group(1) + (new or m.group(2)) + m.group(3)
    b = re.sub(rb"(stream\r?\n)(\xff\xd8.*?)(\r?\nendstream)", js, b, flags=re.S)
    return b

def _blank_strings(seg):
    seg = re.sub(rb"\(((?:\\.|[^\\)])*)\)", lambda m: b"(" + b" " * len(m.group(1)) + b")", seg)
    return re.sub(rb"(?<!<)<([0-9A-Fa-f\s]+)>(?!>)", lambda m: b"<" + b" " * len(m.group(1)) + b">", seg)

def _pdf_blank_inplace(b):
    """No-qpdf fallback. Every edit preserves byte length, so the xref table stays valid."""
    for num, gen in set(re.findall(rb"/Info\s+(\d+)\s+(\d+)\s+R", b)):      # every revision's Info dict, all keys
        b = re.sub(rb"(?<!\d)(" + num + rb"\s+" + gen + rb"\s+obj\b)(.*?)(endobj)",
                   lambda m: m.group(1) + _blank_strings(m.group(2)) + m.group(3), b, flags=re.S)
    keys = rb"(?:Author|Creator|Producer|Subject|Keywords|CreationDate|ModDate|Company|SourceModified|LastModified)"
    b = re.sub(rb"(/" + keys + rb"\s*)\(((?:\\.|[^\\)])*)\)", lambda m: m.group(1) + b"(" + b" " * len(m.group(2)) + b")", b)
    b = re.sub(rb"(/" + keys + rb"\s*)<([0-9A-Fa-f\s]*)>", lambda m: m.group(1) + b"<" + b" " * len(m.group(2)) + b">", b)
    b = re.sub(rb"<\?xpacket begin.*?<\?xpacket end=[^>]*>|<x:xmpmeta\b.*?</x:xmpmeta>", lambda m: b" " * len(m.group(0)), b, flags=re.S)
    def annot(m):
        head = m.group(2)
        k = head.find(b"stream")
        body, rest = (head[:k], head[k:]) if k >= 0 else (head, b"")
        if b"/Annot" in body and re.search(PDF_MARKUP, body):
            body = re.sub(rb"(/(?:T|M|CreationDate)\s*)\(((?:\\.|[^\\)])*)\)", lambda x: x.group(1) + b"(" + b" " * len(x.group(2)) + b")", body)
        return m.group(1) + body + rest + m.group(3)
    b = re.sub(rb"(\d+\s+\d+\s+obj\b)(.*?)(endobj)", annot, b, flags=re.S)
    return b

def sanitize_pdf_bytes(data, label):
    if b"%PDF" not in data[:1024]:
        return None
    qpdf = shutil.which("qpdf")
    if qpdf:
        with tempfile.TemporaryDirectory(prefix="opsec-pdf-") as td:
            src = os.path.join(td, "in.pdf")
            with open(src, "wb") as f:
                f.write(data)
            if subprocess.run([qpdf, "--is-encrypted", src], capture_output=True).returncode == 0:
                warn("%s: encrypted PDF skipped (metadata may remain; decrypt first)" % label)
                return None
            q1, q2, q3, out = (os.path.join(td, x) for x in ("a.qdf", "b.qdf", "c.qdf", "out.pdf"))
            r = subprocess.run([qpdf, "--qdf", "--object-streams=disable", "--no-original-object-ids", src, q1], capture_output=True)
            if r.returncode in (0, 3) and os.path.exists(q1):
                with open(q1, "rb") as f:
                    edited = _pdf_edit_qdf(f.read())
                with open(q2, "wb") as f:
                    f.write(edited)
                fix = shutil.which("fix-qdf")
                src2 = q2
                if fix and subprocess.run([fix, q2, q3], capture_output=True).returncode == 0 and os.path.exists(q3):
                    src2 = q3
                r = subprocess.run([qpdf, "--deterministic-id", "--object-streams=generate", "--compress-streams=y",
                                    "--recompress-flate", "--compression-level=9", src2, out], capture_output=True)
                if r.returncode in (0, 3) and os.path.exists(out):
                    chk = subprocess.run([qpdf, "--check", out], capture_output=True)
                    if chk.returncode in (0, 3):
                        with open(out, "rb") as f:
                            res = f.read()
                        ACTIONS["pdf_rewritten_qpdf"] += 1
                        return res
            warn("%s: qpdf pipeline failed; falling back to in-place blanking" % label)
    exiftool = shutil.which("exiftool")
    if exiftool:
        with tempfile.TemporaryDirectory(prefix="opsec-pdf-") as td:
            src = os.path.join(td, "in.pdf")
            with open(src, "wb") as f:
                f.write(data)
            if subprocess.run([exiftool, "-q", "-q", "-overwrite_original", "-all:all=", src], capture_output=True).returncode == 0:
                with open(src, "rb") as f:
                    data = f.read()
    new = _pdf_blank_inplace(data)
    warn("%s: PDF cleaned WITHOUT qpdf (length-preserving blanking only; compressed objects and prior "
         "incremental revisions may still hold metadata) -- install qpdf" % label)
    ACTIONS["pdf_blanked_fallback"] += 1
    return new if new != data else None

# --------------------------------------------------------------------------- Office (OOXML / ODF / EPUB)
MIN_CORE = (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<cp:coreProperties '
            b'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            b'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            b'xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            b'</cp:coreProperties>')
MIN_APP = (b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<Properties '
           b'xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" '
           b'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"></Properties>')
OX_RULES = [
    (rb"\s(?:w|w14|w15|w16[a-z]*):rsid[A-Za-z]*=\"[0-9A-Fa-f]*\"", b"", 0),
    (rb"<w:rsids>.*?</w:rsids>", b"", re.S),
    (rb"<w:rsids\s*/>", b"", 0),
    (rb"<w:attachedTemplate\b[^>]*/>", b"", 0),
    (rb"<w1[45]:docId\b[^>]*/>", b"", 0),
    (rb"<xr:revisionPtr\b[^>]*/>", b"", 0),
    (rb"<mc:AlternateContent\b[^>]*>(?:(?!</mc:AlternateContent>).)*?x15ac:absPath(?:(?!</mc:AlternateContent>).)*</mc:AlternateContent>", b"", re.S),
    (rb"<x15ac:absPath\b[^>]*/>", b"", 0),
    (rb"(\s(?:\w+:)?author)=\"[^\"]*\"", rb'\1="Author"', 0),
    (rb"(\s(?:\w+:)?initials)=\"[^\"]*\"", rb'\1="A"', 0),
    (rb"(\s(?:\w+:)?(?:date|dateUtc|dT|dt|created))=\"\d{4}-\d{2}-\d{2}T[^\"]*\"", rb'\1="2000-01-01T00:00:00Z"', 0),
    (rb"(\s(?:\w+:)?userId)=\"[^\"]*\"", rb'\1=""', 0),
    (rb"(\s(?:\w+:)?providerId)=\"[^\"]*\"", rb'\1="None"', 0),
    (rb"(<(?:\w+:)?author>)[^<]*(</(?:\w+:)?author>)", rb"\1Author\2", 0),
    (rb"(<dc:creator\b[^>]*>)[^<]*(</dc:creator>)", rb"\1Author\2", 0),
    (rb"(<(dc:date|meta:creation-date|meta:print-date|dcterms:created|dcterms:modified)\b[^>]*>)[^<]*(</\2>)", rb"\g<1>2000-01-01T00:00:00Z\3", 0),
    (rb"(<meta:creator-initials>)[^<]*(</meta:creator-initials>)", rb"\1A\2", 0),
    (rb"(<meta:printed-by>)[^<]*(</meta:printed-by>)", rb"\1Author\2", 0),
    (rb"<config:config-item config:name=\"(?:PrinterName|PrinterSetup|PrinterPaperFromSetup)\"[^>]*>[^<]*</config:config-item>", b"", 0),
    (rb"<config:config-item config:name=\"(?:PrinterName|PrinterSetup)\"[^>]*/>", b"", 0),
]
OX_RULES = [(re.compile(p, f), r) for p, r, f in OX_RULES]
PERSON_PARTS = re.compile(r"(?:commentAuthors|authors|people|person\d*)\.xml$", re.I)

def _office_xml(name, data, label):
    for rx, rep in OX_RULES:
        data = rx.sub(rep, data)
    if PERSON_PARTS.search(name):
        data = re.sub(rb"(\s(?:\w+:)?(?:name|displayName))=\"[^\"]*\"", rb'\1="Author"', data)
    return get_scrubber().scrub(data, label)

def sanitize_office_bytes(data, label, depth=0):
    try:
        zin = zipfile.ZipFile(io.BytesIO(data))
        infos = zin.infolist()
    except (zipfile.BadZipFile, OSError):
        return None
    names = [i.filename for i in infos]
    is_odf = "mimetype" in names or "META-INF/manifest.xml" in names
    drop = set()
    for n in names:
        nl = n.lower()
        if nl == "docprops/custom.xml" or nl.startswith("docprops/thumbnail") or nl.startswith("thumbnails/"):
            drop.add(n)
    entries, ole_warned = [], False
    for info in infos:
        n = info.filename
        if n in drop:
            continue
        if info.flag_bits & 0x1:
            warn("%s: encrypted office container skipped" % label)
            return None
        try:
            b = zin.read(info)
        except Exception as e:
            warn("%s: cannot read member %s (%s)" % (label, n, e))
            return None
        nl = n.lower()
        sub = "%s!%s" % (label, n)
        if nl == "docprops/core.xml":
            b = MIN_CORE
        elif nl == "docprops/app.xml":
            b = MIN_APP
        elif nl == "meta.xml" and is_odf:
            mv = re.search(rb'office:version="([^"]+)"', b)
            b = (b'<?xml version="1.0" encoding="UTF-8"?>\n<office:document-meta '
                 b'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" office:version="' +
                 (mv.group(1) if mv else b"1.2") + b'"><office:meta/></office:document-meta>')
        elif nl.endswith(".rels"):
            b = re.sub(rb"<Relationship\b[^>]*Target=\"[^\"]*(?:docProps/custom\.xml|docProps/thumbnail\.[A-Za-z]+)\"[^>]*/>", b"", b)
            b = re.sub(rb"<Relationship\b[^>]*Type=\"[^\"]*/attachedTemplate\"[^>]*/>", b"", b)
            b = get_scrubber().scrub(b, sub)
        elif nl == "[content_types].xml":
            b = re.sub(rb"<Override\b[^>]*PartName=\"/docProps/(?:custom\.xml|thumbnail\.[A-Za-z]+)\"[^>]*/>", b"", b)
        elif nl == "meta-inf/manifest.xml":
            b = re.sub(rb"<manifest:file-entry\b[^>]*manifest:full-path=\"Thumbnails/[^\"]*\"[^>]*/>", b"", b)
            b = get_scrubber().scrub(b, sub)
        elif nl.endswith((".xml", ".vml", ".xhtml", ".html", ".opf", ".ncx")):
            b = _office_xml(n, b, sub)
        elif ext_of(nl) in JPEG_EXT | {"png", "gif", "webp"}:
            b = strip_image_bytes(b) or b
        elif ext_of(nl) in OOXML_EXT | ODF_EXT and depth < MAX_DEPTH:
            b = sanitize_office_bytes(b, sub, depth + 1) or b
        elif ext_of(nl) == "pdf":
            b = sanitize_pdf_bytes(b, sub) or b
        elif nl.endswith(".bin") and "embeddings" in nl and not ole_warned:
            warn("%s: contains embedded OLE objects (not sanitized; review or remove)" % label)
            ole_warned = True
        elif nl.endswith((".txt", ".json", ".csv")):
            b = get_scrubber().scrub_text_bytes(b, sub)
        stored = (n == "mimetype") or info.compress_type == zipfile.ZIP_STORED
        entries.append((n, b, stored, False))
    if is_odf:
        entries.sort(key=lambda e: 0 if e[0] == "mimetype" else 1)
    ACTIONS["office_rebuilt"] += 1
    return build_zip(entries, office=True)

def build_zip(entries, office=False):
    """entries: (name, data, stored, is_dir|mode). Deterministic: fixed DOS time, no extra fields."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data, stored, mode in entries:
            zi = zipfile.ZipInfo(name, date_time=ZIP_DT)
            zi.compress_type = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
            zi.extra = b""
            zi.comment = b""
            if office:
                zi.create_system = 0
                zi.external_attr = 0
            else:
                zi.create_system = 3
                if name.endswith("/"):
                    zi.external_attr = (0o40755 << 16) | 0x10
                else:
                    zi.external_attr = ((mode if isinstance(mode, int) and mode else 0o100644) & 0xFFFF) << 16
            if zi.compress_type == zipfile.ZIP_DEFLATED:
                z.writestr(zi, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
            else:
                z.writestr(zi, data, compress_type=zipfile.ZIP_STORED)
        z.comment = b""
    return buf.getvalue()

# --------------------------------------------------------------------------- SVG / notebooks
def clean_svg(b):
    b = re.sub(rb"<metadata\b.*?</metadata>", b"", b, flags=re.S | re.I)
    b = re.sub(rb"<metadata\b[^>]*/>", b"", b, flags=re.I)
    b = re.sub(rb"\s(?:inkscape:export-filename|inkscape:export-xdpi|inkscape:export-ydpi|sodipodi:docname|sodipodi:docbase|"
               rb"inkscape:window-width|inkscape:window-height|inkscape:window-x|inkscape:window-y|inkscape:window-maximized|"
               rb"inkscape:version)=\"[^\"]*\"", b"", b)
    b = re.sub(rb"<!--\s*Generator:.*?-->", b"", b, flags=re.S)
    b = re.sub(rb"<i:pgf\b.*?</i:pgf>", b"", b, flags=re.S)
    return b

def clean_ipynb(b):
    try:
        nb = json.loads(b.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return b
    changed = False
    md = nb.get("metadata") if isinstance(nb, dict) else None
    if isinstance(md, dict) and md.pop("papermill", None) is not None:
        changed = True
    for cell in (nb.get("cells") or []) if isinstance(nb, dict) else []:
        cm = cell.get("metadata")
        if isinstance(cm, dict):
            for k in ("execution", "ExecuteTime", "papermill"):
                if cm.pop(k, None) is not None:
                    changed = True
    return (json.dumps(nb, indent=1, ensure_ascii=False) + "\n").encode("utf-8") if changed else b

# --------------------------------------------------------------------------- junk / archives
def is_junk(name, path, is_dir):
    o = OPTS
    if is_dir:
        if name in JUNK_DIRS or name in VCS_DIRS:
            return True
        if not o.keep_credentials and name in CRED_DIRS:
            return True
        return os.path.isfile(os.path.join(path, "pyvenv.cfg"))
    if name in JUNK_FILES or any(fnmatch.fnmatchcase(name, g) for g in JUNK_GLOBS):
        return True
    if name in (".gitmodules",):
        return True
    if name.startswith("._") and is_appledouble(path):
        return True
    if name == "settings.local.json" and os.path.basename(os.path.dirname(path)) == ".claude":
        return True
    if not o.keep_credentials and name not in CRED_KEEP:
        if name in CRED_FILES or any(fnmatch.fnmatchcase(name, g) for g in CRED_GLOBS):
            return True
    return False

def remove_junk(root, label):
    for dp, dns, fns in os.walk(root, topdown=True):
        keep = []
        for d in sorted(dns):
            p = os.path.join(dp, d)
            if os.path.islink(p):
                rmtree_any(p)
                continue
            if is_junk(d, p, True):
                if rmtree_any(p):
                    ACTIONS["junk_removed_nested"] += 1
            else:
                keep.append(d)
        dns[:] = keep
        for f in fns:
            p = os.path.join(dp, f)
            if is_junk(f, p, False) and rmtree_any(p):
                ACTIONS["junk_removed_nested"] += 1

def _safe_member(name):
    n = name.replace("\\", "/")
    return not (n.startswith("/") or re.match(r"^[A-Za-z]:", n) or ".." in n.split("/"))

def sanitize_zip_file(path, label, depth):
    try:
        z = zipfile.ZipFile(path)
        infos = z.infolist()
    except (zipfile.BadZipFile, OSError) as e:
        warn("%s: unreadable zip (%s)" % (label, e))
        return
    if sum(i.file_size for i in infos) > MAX_UNPACK:
        warn("%s: zip exceeds unpack cap; only container NOT sanitized" % label)
        return
    if any(i.flag_bits & 1 for i in infos):
        warn("%s: encrypted zip members; container NOT sanitized" % label)
        return
    with tempfile.TemporaryDirectory(prefix="opsec-zip-") as td:
        modes = {}
        for i in infos:
            if not _safe_member(i.filename):
                warn("%s: dropped unsafe member path %r" % (label, i.filename))
                continue
            mode = (i.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                warn("%s: dropped symlink member %r" % (label, i.filename))
                continue
            dest = os.path.join(td, i.filename)
            if i.is_dir():
                os.makedirs(dest, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with z.open(i) as src, open(dest, "wb") as out:
                shutil.copyfileobj(src, out)
            modes[i.filename.replace("\\", "/")] = mode
        z.close()
        remove_junk(td, label)
        sanitize_tree(td, depth + 1, label + "!")
        entries = []
        for dp, dns, fns in os.walk(td):
            dns.sort()
            rel_d = os.path.relpath(dp, td).replace(os.sep, "/")
            if rel_d != ".":
                entries.append((rel_d + "/", b"", True, 0o40755))
            for f in sorted(fns):
                p = os.path.join(dp, f)
                rel = os.path.relpath(p, td).replace(os.sep, "/")
                with open(p, "rb") as fh:
                    data = fh.read()
                ex = modes.get(rel, 0) & 0o111
                entries.append((rel, data, False, 0o100755 if ex else 0o100644))
        entries.sort(key=lambda e: e[0])
        write_atomic(path, build_zip(entries))
        ACTIONS["zip_rebuilt"] += 1

def _tar_open_mode(ext):
    return {"tar": "", "tgz": "gz", "tar.gz": "gz", "tar.bz2": "bz2", "tbz2": "bz2", "tbz": "bz2",
            "tar.xz": "xz", "txz": "xz"}.get(ext, "")

def write_tar(entries_root, out_path, comp, arc_prefix=""):
    raw = open(out_path, "wb")
    try:
        if comp == "gz":
            fobj = gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9)
        elif comp == "bz2":
            fobj = bz2.BZ2File(raw, "wb", compresslevel=9)
        elif comp == "xz":
            fobj = lzma.LZMAFile(raw, "wb", preset=9)
        else:
            fobj = raw
        with tarfile.open(fileobj=fobj, mode="w", format=tarfile.GNU_FORMAT) as tf:
            items = []
            for dp, dns, fns in os.walk(entries_root):
                for d in dns:
                    items.append(os.path.join(dp, d))
                for f in fns:
                    items.append(os.path.join(dp, f))
            for p in sorted(items, key=lambda x: os.path.relpath(x, entries_root).replace(os.sep, "/")):
                rel = os.path.relpath(p, entries_root).replace(os.sep, "/")
                arc = (arc_prefix + "/" + rel) if arc_prefix else rel
                st_ = os.lstat(p)
                ti = tarfile.TarInfo(arc)
                ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = EPOCH, 0, 0, "", ""
                if stat.S_ISLNK(st_.st_mode):
                    ti.type, ti.linkname, ti.mode = tarfile.SYMTYPE, os.readlink(p), 0o777
                    tf.addfile(ti)
                elif stat.S_ISDIR(st_.st_mode):
                    ti.type, ti.mode = tarfile.DIRTYPE, 0o755
                    tf.addfile(ti)
                elif stat.S_ISREG(st_.st_mode):
                    ti.size, ti.mode = st_.st_size, (0o755 if st_.st_mode & 0o100 else 0o644)
                    with open(p, "rb") as fh:
                        tf.addfile(ti, fh)
        if fobj is not raw:
            fobj.close()
    finally:
        raw.close()

def sanitize_tar_file(path, label, depth, ext):
    comp = _tar_open_mode(ext)
    try:
        tf = tarfile.open(path, "r:" + comp if comp else "r:")
        members = tf.getmembers()
    except (tarfile.TarError, OSError, EOFError) as e:
        warn("%s: unreadable tar (%s)" % (label, e))
        return
    if sum(m.size for m in members) > MAX_UNPACK:
        warn("%s: tar exceeds unpack cap; NOT sanitized" % label)
        return
    with tempfile.TemporaryDirectory(prefix="opsec-tar-") as td:
        for m in members:
            if not _safe_member(m.name) or not (m.isfile() or m.isdir()):
                if not (m.isfile() or m.isdir()):
                    warn("%s: dropped non-regular member %r (%s)" % (label, m.name, "link/device"))
                continue
            dest = os.path.join(td, m.name)
            if m.isdir():
                os.makedirs(dest, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            src = tf.extractfile(m)
            with open(dest, "wb") as out:
                shutil.copyfileobj(src, out)
            os.chmod(dest, 0o755 if m.mode & 0o100 else 0o644)
        tf.close()
        remove_junk(td, label)
        sanitize_tree(td, depth + 1, label + "!")
        tmp_out = path + ".opsec-tmp"
        write_tar(td, tmp_out, comp)
        os.replace(tmp_out, path)
        ACTIONS["tar_rebuilt"] += 1

def sanitize_gz_file(path, label):
    try:
        with gzip.open(path, "rb") as g:
            data = g.read(MAX_TEXT + 1)
    except (OSError, EOFError) as e:
        warn("%s: unreadable gzip (%s)" % (label, e))
        return
    if len(data) > MAX_TEXT:
        warn("%s: gzip payload too large; header normalized only" % label)
        return
    inner = label[:-3] if label.endswith(".gz") else label
    new = get_scrubber().scrub_text_bytes(data, inner)
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0, compresslevel=9) as g:
        g.write(new)
    write_atomic(path, buf.getvalue())
    ACTIONS["gzip_rebuilt"] += 1

# --------------------------------------------------------------------------- external tools (nested trees, git history)
AV_EXT = {"mp4", "mov", "m4v", "m4a", "3gp", "3g2", "mkv", "webm", "avi", "mp3", "flac", "wav", "aiff"}
EXIF_WRITABLE = {"heic", "heif", "avif", "tif", "tiff", "dng", "cr2", "cr3", "nef", "arw", "orf", "rw2", "raf", "psd",
                 "mp4", "mov", "m4v", "m4a", "3gp", "mp3", "flac"}

def external_media_clean(path, label):
    ext = ext_of(path)
    did = False
    ff = shutil.which("ffmpeg")
    if ff and ext in AV_EXT:
        tmp = path + ".opsec-tmp." + ext
        r = subprocess.run([ff, "-nostdin", "-v", "error", "-y", "-i", path, "-map", "0:v?", "-map", "0:a?", "-map", "0:s?",
                            "-dn", "-map_metadata", "-1", "-map_metadata:s:v", "-1", "-map_metadata:s:a", "-1",
                            "-map_chapters", "-1", "-c", "copy", "-fflags", "+bitexact", "-flags:v", "+bitexact",
                            "-flags:a", "+bitexact", tmp], capture_output=True)
        if r.returncode == 0 and os.path.getsize(tmp) > 0:
            os.replace(tmp, path)
            did = True
        elif os.path.exists(tmp):
            os.unlink(tmp)
    ex = shutil.which("exiftool")
    if ex and ext in EXIF_WRITABLE:
        args = [ex, "-q", "-q", "-m", "-overwrite_original", "-all=", "-tagsFromFile", "@", "-Orientation"]
        if OPTS.keep_icc:
            args += ["-ICC_Profile"]
        if subprocess.run(args + [path], capture_output=True).returncode <= 1:
            did = True
    if not did and ext in (AV_EXT | EXIF_WRITABLE):
        warn("%s: %s metadata NOT removed (install exiftool/ffmpeg)" % (label, ext))
    return did

def sniff_ext(data):
    """Infer a container/media extension from magic bytes (git blobs have no names)."""
    if data[4:8] == b"ftyp":
        brand = data[8:12]
        if brand in (b"heic", b"heix", b"mif1", b"msf1", b"hevc"):
            return "heic"
        if brand in (b"avif", b"avis"):
            return "avif"
        return "mov" if brand == b"qt  " else "mp4"
    if data[:4] in (b"II*\x00", b"MM\x00*"):
        return "tif"
    if data[:2] == b"\x1f\x8b":
        try:
            head = gzip.GzipFile(fileobj=io.BytesIO(data)).read(512)
            return "tar.gz" if head[257:262] == b"ustar" else "gz"
        except Exception:
            return "gz"
    if data[257:262] == b"ustar":
        return "tar"
    if data[:4] == b"PK\x03\x04":
        return "zip"
    if data[:3] == b"ID3" or data[:2] in (b"\xff\xfb", b"\xff\xf3"):
        return "mp3"
    if data[:4] == b"fLaC":
        return "flac"
    if data[:4] == b"\x1a\x45\xdf\xa3":
        return "mkv"
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "wav"
    if data[:4] == b"8BPS":
        return "psd"
    return None

# --------------------------------------------------------------------------- tree walk
def identity_rename(root, label_prefix):
    if OPTS.no_rename:
        return
    s = get_scrubber()
    for dp, dns, fns in os.walk(root, topdown=False):
        if ".git" in dp.split(os.sep):
            continue
        for name in fns + dns:
            if name == ".git":
                continue
            new = s.scrub(name.encode("utf-8", "surrogateescape"), None, only=IDENTITY_RULES).decode("utf-8", "surrogateescape")
            new = new.replace("/", "_").replace(os.sep, "_")
            if new and new != name:
                src = os.path.join(dp, name)
                dst = os.path.join(dp, new)
                k = 1
                while os.path.lexists(dst):
                    base, dot, ext = new.partition(".")
                    dst = os.path.join(dp, "%s_%d%s%s" % (base, k, dot, ext))
                    k += 1
                os.rename(src, dst)
                REDACTIONS[label_prefix + os.path.relpath(dst, root)]["renamed_identity_in_filename"] += 1

def sanitize_file(path, rel, depth, label_prefix):
    label = label_prefix + rel
    name = os.path.basename(path)
    ext = ext_of(name)
    try:
        size = os.path.getsize(path)
    except OSError:
        return
    if ext in OOXML_EXT or ext in ODF_EXT or ext == "epub":
        with open(path, "rb") as f:
            new = sanitize_office_bytes(f.read(), label, depth)
        if new:
            write_atomic(path, new)
        return
    if ext in PACKAGE_EXT:
        ACTIONS["packages_untouched"] += 1
        warn("%s: application package left byte-identical (signatures); review manually" % label)
        return
    if ext == "zip":
        if depth < MAX_DEPTH:
            sanitize_zip_file(path, label, depth)
        return
    if ext in ("tar", "tar.gz", "tgz", "tar.bz2", "tbz2", "tbz", "tar.xz", "txz"):
        if depth < MAX_DEPTH:
            sanitize_tar_file(path, label, depth, ext)
        return
    if ext == "gz":
        sanitize_gz_file(path, label)
        return
    if ext == "pdf":
        with open(path, "rb") as f:
            new = sanitize_pdf_bytes(f.read(), label)
        if new:
            write_atomic(path, new)
        return
    if ext in JPEG_EXT | {"png", "webp", "gif"}:
        with open(path, "rb") as f:
            new = strip_image_bytes(f.read())
        if new:
            write_atomic(path, new)
            ACTIONS["image_stripped_stdlib"] += 1
        return
    if ext in OPAQUE_EXT:
        if depth > 0:                      # top level is handled by the shell's mat2/ffmpeg/exiftool layers
            external_media_clean(path, label)
        if ext in QT_EXT:                  # stdlib safety net at every depth (idempotent after ffmpeg/exiftool)
            with open(path, "rb") as f:
                new = strip_quicktime(f.read())
            if new:
                write_atomic(path, new)
                ACTIONS["quicktime_atoms_neutralised"] += 1
        return
    if size > MAX_TEXT:
        warn("%s: larger than text-scan limit; content NOT scrubbed" % label)
        return
    with open(path, "rb") as f:
        data = f.read()
    new = data
    if ext == "svg":
        new = clean_svg(new)
    elif ext == "ipynb":
        new = clean_ipynb(new)
    new = get_scrubber().scrub_text_bytes(new, label)
    if new != data:
        write_atomic(path, new)

def sanitize_tree(root, depth=0, label_prefix=""):
    identity_rename(root, label_prefix)
    for dp, dns, fns in os.walk(root, topdown=True):
        dns[:] = sorted(d for d in dns if not (depth == 0 and d == ".git"))
        for f in sorted(fns):
            p = os.path.join(dp, f)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            try:
                sanitize_file(p, rel, depth, label_prefix)
            except Exception as e:  # never abort the whole run on one file
                warn("%s: sanitizer error %s: %s" % (label_prefix + rel, type(e).__name__, e))

# --------------------------------------------------------------------------- git-filter-repo hooks
def scrub_blob(data):
    global OPTS
    OPTS = OPTS or opts_from_env()
    if len(data) > MAX_TEXT:
        return data
    try:
        if data[:4] in (b"\xff\xd8\xff\xe0", b"\xff\xd8\xff\xe1", b"\xff\xd8\xff\xdb", b"\xff\xd8\xff\xee") or data[:4] in (b"\x89PNG", b"GIF8") or (data[:4] == b"RIFF" and data[8:12] == b"WEBP"):
            return strip_image_bytes(data) or data
        if data[:2] == b"PK" and (b"[Content_Types].xml" in data[:4096] or b"mimetypeapplication/vnd.oasis" in data[:200]):
            return sanitize_office_bytes(data, "git-blob") or data
        if data[:5] == b"%PDF-":
            return sanitize_pdf_bytes(data, "git-blob") or data
        ext = sniff_ext(data)
        if ext:
            with tempfile.TemporaryDirectory(prefix="opsec-blob-") as td:
                p = os.path.join(td, "blob." + ext)
                with open(p, "wb") as f:
                    f.write(data)
                sanitize_file(p, "blob." + ext, 1, "git-history:")
                with open(p, "rb") as f:
                    return f.read()
        return get_scrubber().scrub_text_bytes(data, "git-history-blobs")
    except Exception:
        return data

def scrub_message(msg):
    return get_scrubber().scrub(msg, "git-history-messages")

def scrub_refname(ref):
    out = get_scrubber().scrub(ref, None, only=IDENTITY_RULES | {"email"})
    return out if out.strip(b"/") else ref

def junk_path_in_history(path):
    """Name-only junk/credential test for paths inside git history (no file on disk to inspect)."""
    global OPTS
    OPTS = OPTS or opts_from_env()
    parts = path.split("/")
    base = parts[-1]
    for d in parts[:-1]:
        if d in JUNK_DIRS or d in VCS_DIRS or (not OPTS.keep_credentials and d in CRED_DIRS):
            return True
    if base in JUNK_FILES or base == ".gitmodules" or any(fnmatch.fnmatchcase(base, g) for g in JUNK_GLOBS):
        return True
    if base.startswith("._") or path.endswith(".claude/settings.local.json"):
        return True
    if not OPTS.keep_credentials and base not in CRED_KEEP:
        if base in CRED_FILES or any(fnmatch.fnmatchcase(base, g) for g in CRED_GLOBS):
            return True
    return False

def scrub_filename(fn):
    if junk_path_in_history(fn.decode("utf-8", "surrogateescape")):
        REDACTIONS["git-history-paths"]["dropped_breadcrumb_or_credential"] += 1
        return None                       # filter-repo: remove this path from every commit
    out = get_scrubber().scrub(fn, None, only=IDENTITY_RULES)
    return out or fn

# --------------------------------------------------------------------------- commands
def cmd_deep(a):
    global OPTS
    OPTS = opts_from_env()
    get_scrubber()
    sanitize_tree(a.root, 0, "")
    report(a.report)

def cmd_tree_filter(a):
    """git filter-branch --tree-filter hook: runs inside each checked-out commit."""
    global OPTS
    OPTS = opts_from_env()                      # renames are deterministic, so they stay consistent across commits
    root = os.getcwd()
    remove_junk(root, "git-history:")
    sanitize_tree(root, 1, "git-history:")

def cmd_scrub_stdin(a):
    global OPTS
    OPTS = opts_from_env()
    data = sys.stdin.buffer.read()
    sys.stdout.buffer.write(get_scrubber().scrub(data, None))

def cmd_gitleaks_apply(a):
    try:
        with open(a.report_json, encoding="utf-8") as f:
            findings = json.load(f) or []
    except (OSError, ValueError):
        findings = []
    per = collections.defaultdict(set)
    for fi in findings:
        sec, fpath, rule = fi.get("Secret") or "", fi.get("File") or "", fi.get("RuleID") or "generic"
        if len(sec) < 6 or not fpath:
            continue
        p = fpath if os.path.isabs(fpath) else os.path.join(a.root, fpath)
        p = os.path.realpath(p)
        if not p.startswith(os.path.realpath(a.root) + os.sep) or "/.git/" in p:
            continue
        per[p].add((sec, re.sub(r"[^A-Za-z0-9]+", "_", rule).upper()))
    n = 0
    for p, items in per.items():
        try:
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            continue
        new = data
        for sec, rule in sorted(items, key=lambda x: -len(x[0])):
            new = new.replace(sec.encode("utf-8"), b"REDACTED_GITLEAKS_" + rule.encode())
        if new != data:
            write_atomic(p, new)
            REDACTIONS[os.path.relpath(p, a.root)]["gitleaks"] += 1
            n += 1
    print("    gitleaks findings applied to %d file(s)" % n)
    report(a.report)

def cmd_xattr_strip(a):
    if not hasattr(os, "listxattr"):
        print("    python xattr API unavailable on this OS")
        return 2
    n = 0
    stuck = set()
    for dp, dns, fns in os.walk(a.root):
        for name in dns + fns + ([] if dp != a.root else [""]):
            p = os.path.join(dp, name) if name else dp
            try:
                attrs = os.listxattr(p, follow_symlinks=False)
            except OSError:
                continue
            for at in attrs:
                try:
                    os.removexattr(p, at, follow_symlinks=False)
                    n += 1
                except OSError:
                    stuck.add(at)
    print("    removed %d extended attribute(s)%s" % (n, ("; could not remove: " + ", ".join(sorted(stuck))) if stuck else ""))
    return 0

def cmd_symlinks(a):
    root = os.path.realpath(a.root)
    removed = 0
    for dp, dns, fns in os.walk(a.root):
        for name in dns + fns:
            p = os.path.join(dp, name)
            if not os.path.islink(p):
                continue
            tgt = os.readlink(p)
            res = os.path.realpath(os.path.join(os.path.dirname(p), tgt))
            if os.path.isabs(tgt) or not (res == root or res.startswith(root + os.sep)):
                os.unlink(p)
                removed += 1
                print("    removed symlink %s (points outside tree)" % os.path.relpath(p, a.root))
    print("    unsafe symlinks removed: %d" % removed)

def cmd_package(a):
    src = a.root.rstrip("/")
    if a.fmt == "zip":
        entries = []
        for dp, dns, fns in os.walk(src):
            dns.sort()
            rel_d = os.path.relpath(dp, src).replace(os.sep, "/")
            entries.append(((a.name + "/" + rel_d + "/") if rel_d != "." else (a.name + "/"), b"", True, 0o40755))
            for f in sorted(fns):
                p = os.path.join(dp, f)
                if os.path.islink(p):
                    continue
                rel = os.path.relpath(p, src).replace(os.sep, "/")
                with open(p, "rb") as fh:
                    data = fh.read()
                mode = 0o100755 if os.stat(p).st_mode & 0o100 else 0o100644
                entries.append((a.name + "/" + rel, data, False, mode))
        entries.sort(key=lambda e: e[0])
        with open(a.out, "wb") as f:
            f.write(build_zip(entries))
    else:
        write_tar(src, a.out, "gz", arc_prefix=a.name)
    print("    wrote %s" % a.out)

def report(path):
    tot = collections.Counter()
    for _, c in REDACTIONS.items():
        tot.update(c)
    if path:
        new = not os.path.exists(path)
        with open(path, "a", encoding="utf-8") as f:
            if new:
                f.write("file\trule\tcount\n")
            for lbl in sorted(REDACTIONS):
                for rule, n in sorted(REDACTIONS[lbl].items()):
                    f.write("%s\t%s\t%d\n" % (lbl.replace("\t", " "), rule, n))
    print("    files with content changes: %d" % len(REDACTIONS))
    for rule, n in sorted(tot.items(), key=lambda x: (-x[1], x[0])):
        print("      %-32s %d" % (rule, n))
    for k, n in sorted(ACTIONS.items()):
        print("      [action] %-23s %d" % (k, n))
    if WARNINGS:
        print("    engine warnings: %d (see log)" % len(WARNINGS))

def main(argv):
    ap = argparse.ArgumentParser(prog="opsec_helper")
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("deep"); p.add_argument("--root", required=True); p.add_argument("--report")
    sp.add_parser("scrub-stdin")
    sp.add_parser("tree-filter")
    p = sp.add_parser("gitleaks-apply"); p.add_argument("--root", required=True); p.add_argument("--report-json", required=True); p.add_argument("--report")
    p = sp.add_parser("xattr-strip"); p.add_argument("--root", required=True)
    p = sp.add_parser("symlinks"); p.add_argument("--root", required=True)
    p = sp.add_parser("package"); p.add_argument("--root", required=True); p.add_argument("--out", required=True)
    p.add_argument("--fmt", choices=("zip", "tgz"), required=True); p.add_argument("--name", required=True)
    a = ap.parse_args(argv)
    fn = {"deep": cmd_deep, "scrub-stdin": cmd_scrub_stdin, "tree-filter": cmd_tree_filter, "gitleaks-apply": cmd_gitleaks_apply,
          "xattr-strip": cmd_xattr_strip, "symlinks": cmd_symlinks, "package": cmd_package}[a.cmd]
    rc = fn(a)
    return rc or 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
PYHELPER

pyrun() { "$PY" -I -S "$HELPER" "$@"; }

# ============================================================================
#  Dependency checks
# ============================================================================
HAVE_MAT2=0; HAVE_EXIF=0; HAVE_QPDF=0; HAVE_GITLEAKS=0; HAVE_FILTER_REPO=0; HAVE_FFMPEG=0; HAVE_GIT=0
hint() {  # tool brew apt purpose
  degr "'$1' not found -> $4"
  _emit "        install: macOS: brew install $2    |    Debian/Ubuntu: sudo apt install $3"
}
check_deps() {
  section "Dependency check"
  if [ -n "$PY" ]; then ok "python3: $("$PY" -I -S -c 'import sys;print(sys.version.split()[0])')"
  else hint python3 python python3 "office/PDF/archive/image fallback, text+PII+secret scrubbing and audit are SKIPPED"; fi
  if have mat2 && mat2 --version >/dev/null 2>&1; then HAVE_MAT2=1; ok "mat2: $(mat2 --version 2>&1 | head -1)"
  else
    if have mat2; then degr "mat2 is installed but broken (mat2 --version fails); skipping mat2 layer"
    else hint mat2 mat2 mat2 "no broad-format metadata layer (audio/video/epub/torrent); other layers still run"; fi
  fi
  if have exiftool; then HAVE_EXIF=1; ok "exiftool: $(exiftool -ver 2>/dev/null)"
  else hint exiftool exiftool libimage-exiftool-perl "HEIC/TIFF/RAW/video metadata not stripped (JPEG/PNG/WebP/GIF still handled natively)"; fi
  if have qpdf; then HAVE_QPDF=1; ok "qpdf: $(qpdf --version 2>/dev/null | head -1)"
  else hint qpdf qpdf qpdf "PDFs only get length-preserving blanking; compressed objects & incremental revisions may keep metadata"; fi
  if have gitleaks; then HAVE_GITLEAKS=1; ok "gitleaks: $(gitleaks version 2>/dev/null | head -1)"
  else hint gitleaks gitleaks gitleaks "secret detection relies on built-in regexes only"; fi
  if have git; then HAVE_GIT=1; fi
  if [ $HAVE_GIT -eq 1 ] && git filter-repo --version >/dev/null 2>&1; then HAVE_FILTER_REPO=1; ok "git-filter-repo: $(git filter-repo --version 2>/dev/null)"
  else
    if [ "$VCS_MODE" = "rewrite" ]; then hint git-filter-repo git-filter-repo git-filter-repo "--rewrite-git falls back to git filter-branch (identities/dates/messages only; historical FILE CONTENTS NOT scrubbed)"
    else info "git-filter-repo not found (only needed for --rewrite-git)"; fi
  fi
  if have ffmpeg; then HAVE_FFMPEG=1; ok "ffmpeg: present (container-level A/V metadata removal)"
  else info "ffmpeg not found (optional; brew install ffmpeg | sudo apt install ffmpeg) -- video/audio rely on exiftool/mat2"; fi
  if [ $IS_MAC -eq 1 ]; then
    have xattr || degr "macOS 'xattr' missing (unexpected); extended attributes may persist"
    have SetFile && info "SetFile: present" || info "SetFile not found (optional; xcode-select --install). Birth time is reset via utimes() instead."
  else
    if [ -z "$PY" ] && ! have setfattr; then hint setfattr attr attr "extended attributes cannot be stripped on Linux"; fi
  fi
}

# ============================================================================
#  Identity discovery (what "you" look like on this machine)
# ============================================================================
TERMS="$WORK/terms.tsv"
add_term() { [ -n "${2:-}" ] && printf '%s\t%s\n' "$1" "$(printf '%s' "$2" | tr '\t\r\n' '   ')" >>"$TERMS"; }
collect_identity() {
  section "Identity discovery (values are NOT logged)"
  : >"$TERMS"; chmod 600 "$TERMS"
  local u fn h d n
  u="${USER:-$(id -un 2>/dev/null || true)}"; add_term user "$u"
  [ -n "${LOGNAME:-}" ] && [ "${LOGNAME:-}" != "$u" ] && add_term user "$LOGNAME"
  [ -n "${SUDO_USER:-}" ] && add_term user "$SUDO_USER"
  if [ $IS_MAC -eq 1 ]; then fn="$(id -F 2>/dev/null || true)"
  else fn="$(getent passwd "$u" 2>/dev/null | cut -d: -f5 | cut -d, -f1)"; fi
  add_term fullname "$fn"
  for h in "$(hostname 2>/dev/null)" "$(hostname -s 2>/dev/null)" "$(uname -n 2>/dev/null)"; do add_term host "$h"; done
  if [ $IS_MAC -eq 1 ] && have scutil; then
    for k in ComputerName LocalHostName HostName; do add_term host "$(scutil --get $k 2>/dev/null || true)"; done
    scutil --dns 2>/dev/null | awk '/search domain/ {print $NF}' | sort -u | while read -r d; do add_term domain "$d"; done
  fi
  if [ -r /etc/resolv.conf ]; then
    awk '/^(search|domain)[ \t]/ {for (i=2;i<=NF;i++) print $i}' /etc/resolv.conf 2>/dev/null | sort -u | while read -r d; do add_term domain "$d"; done
  fi
  d="$(hostname -f 2>/dev/null || true)"; case "$d" in *.*) add_term domain "${d#*.}";; esac
  if [ $HAVE_GIT -eq 1 ]; then
    add_term gitname  "$(git config --global user.name 2>/dev/null || true)"
    add_term gitemail "$(git config --global user.email 2>/dev/null || true)"
    if [ -d "$TARGET_ABS/.git" ]; then
      add_term gitname  "$(git -C "$TARGET_ABS" config user.name 2>/dev/null || true)"
      add_term gitemail "$(git -C "$TARGET_ABS" config user.email 2>/dev/null || true)"
    fi
  fi
  local t
  for t in ${REDACT_TERMS[@]+"${REDACT_TERMS[@]}"}; do add_term term "$t"; done
  for f in ${REDACT_FILES[@]+"${REDACT_FILES[@]}"}; do
    [ -r "$f" ] || die "cannot read --redact-file $f"
    grep -v '^[[:space:]]*#' "$f" | sed 's/[[:space:]]*$//' | while IFS= read -r t; do [ -n "$t" ] && add_term term "$t"; done
  done
  for d in ${INTERNAL_DOMAINS[@]+"${INTERNAL_DOMAINS[@]}"}; do add_term domain "$d"; done
  # drop generic/noise domains
  if [ -s "$TERMS" ]; then
    { grep -v -i -E $'^domain\t(local|localdomain|lan|home|home\\.arpa|domain|example\\.com|internal)$' "$TERMS" || true; } | sort -u >"$TERMS.tmp"
    mv "$TERMS.tmp" "$TERMS"
  fi
  chmod 600 "$TERMS"
  n=$(wc -l <"$TERMS" | tr -d ' ')
  ok "identity terms collected: $n (kinds: $(cut -f1 "$TERMS" | sort | uniq -c | awk '{printf "%s=%s ", $2, $1}'))"
}

build_opts_json() {
  local allow="" d first=1
  for d in ${ALLOW_EMAIL_DOMAINS[@]+"${ALLOW_EMAIL_DOMAINS[@]}"}; do
    d="$(printf '%s' "$d" | tr -cd 'A-Za-z0-9.-')"
    if [ $first -eq 1 ]; then allow="\"$d\""; first=0; else allow="$allow,\"$d\""; fi
  done
  b() { [ "$1" -eq 1 ] && echo true || echo false; }
  OPSEC_OPTS_JSON="{\"keep_icc\":$(b $KEEP_ICC),\"keep_text_tz\":$(b $KEEP_TEXT_TZ),\"no_secrets\":$(b $NO_SECRETS),\"no_pii\":$(b $NO_PII),\"keep_credentials\":$(b $KEEP_CREDS),\"binary_path_scrub\":$(b $BINARY_PATH_SCRUB),\"no_rename\":$(b $NO_RENAME),\"redact_tz_names\":$(b $REDACT_TZ_NAMES),\"no_bare_username\":$(b $NO_BARE_USERNAME),\"allow_email_domain\":[${allow}],\"vcs_mode\":\"$VCS_MODE\"}"
  export OPSEC_OPTS_JSON
  export OPSEC_TERMS="$TERMS"
  export OPSEC_HELPER_DIR="$WORK"
}

# ============================================================================
#  Layers
# ============================================================================
clone_target() {
  section "Clone (source is never modified)"
  local cpflags="-R"
  [ $IS_MAC -eq 1 ] && cpflags="-R -X"   # -X: do not copy xattrs / resource forks
  if [ -d "$TARGET_ABS" ]; then
    # shellcheck disable=SC2086
    cp $cpflags "$TARGET_ABS" "$OUT" || die "copy failed"
  else
    mkdir -p "$OUT" || die "mkdir failed"
    # shellcheck disable=SC2086
    cp $cpflags "$TARGET_ABS" "$OUT/" || die "copy failed"
  fi
  ok "copied to $OUT ($(du -sh "$OUT" 2>/dev/null | cut -f1))"
}

layer_specials() {
  section "Special files & symlinks"
  local n
  n=$(find "$ROOT" \( -type p -o -type s -o -type b -o -type c \) -print 2>/dev/null | wc -l | tr -d ' ')
  find "$ROOT" \( -type p -o -type s -o -type b -o -type c \) -exec rm -f {} + 2>/dev/null
  ok "removed $n fifo/socket/device node(s)"
  if [ -n "$PY" ]; then pyrun symlinks --root "$ROOT" | tee -a "$LOG_FILE"
  else
    find "$ROOT" -type l -print 2>/dev/null | while IFS= read -r l; do
      t="$(readlink "$l")"
      case "$t" in /*|*..*) rm -f "$l"; _emit "    removed symlink ${l#"$ROOT"/} (absolute or escaping target)";; esac
    done
  fi
}

layer_vcs() {
  section "Version control metadata (mode: $VCS_MODE)"
  local others
  others=$(find "$ROOT" \( -name .hg -o -name .svn -o -name .bzr -o -name _darcs -o -name CVS -o -name .fslckout -o -name _FOSSIL_ \) -prune -print 2>/dev/null | wc -l | tr -d ' ')
  find "$ROOT" \( -name .hg -o -name .svn -o -name .bzr -o -name _darcs -o -name CVS -o -name .fslckout -o -name _FOSSIL_ \) -prune -exec rm -rf {} + 2>/dev/null
  [ "$others" -gt 0 ] && ok "removed $others non-git VCS metadata dir(s) (.hg/.svn/.bzr/...)"
  local gits
  gits=$(find "$ROOT" -name .git -prune -print 2>/dev/null | wc -l | tr -d ' ')
  if [ "$gits" -eq 0 ]; then info "no git metadata present"; return; fi
  case "$VCS_MODE" in
    strip)
      find "$ROOT" -name .git -prune -exec rm -rf {} + 2>/dev/null
      find "$ROOT" -name .gitmodules -type f -exec rm -f {} + 2>/dev/null
      ok "deleted $gits .git dir/file(s) and .gitmodules"
      ;;
    keep)
      warn "--keep-git: .git retained UNMODIFIED (identities, timezones, reflogs, remotes, full history all leak)"
      ;;
    rewrite)
      # nested repos / submodule gitlinks are always stripped (gitdir: points at absolute host paths)
      find "$ROOT" -mindepth 2 -name .git -prune -exec rm -rf {} + 2>/dev/null
      if [ ! -d "$ROOT/.git" ]; then warn "top-level .git is not a directory (worktree/gitlink); stripped instead"; rm -rf "$ROOT/.git"; return; fi
      [ $HAVE_GIT -eq 1 ] || { degr "git not installed; cannot rewrite, stripping instead"; rm -rf "$ROOT/.git"; return; }
      git_rewrite
      ;;
  esac
}

git_rewrite() {
  local bare="$WORK/rewrite.git" GD
  export OPSEC_GIT_NAME="$GIT_NAME" OPSEC_GIT_EMAIL="$GIT_EMAIL"
  info "mirroring repository into an isolated bare clone (working tree is left untouched)"
  git clone --quiet --mirror --no-hardlinks "$ROOT/.git" "$bare" 2>>"$LOG_FILE" || { degr "mirror clone failed; stripping .git instead"; rm -rf "$ROOT/.git"; return; }
  # stash, notes and remote-tracking refs carry identities/timestamps of their own: drop them
  git --git-dir="$bare" for-each-ref --format='%(refname)' refs/stash refs/notes refs/remotes refs/original 2>/dev/null |
    while IFS= read -r r; do git --git-dir="$bare" update-ref -d "$r" 2>/dev/null; done
  local pre='import os, sys
d = os.environ.get("OPSEC_HELPER_DIR")
if d and d not in sys.path: sys.path.insert(0, d)
import opsec_helper as _oh
'
  if [ $HAVE_FILTER_REPO -eq 1 ]; then
    info "git filter-repo: identities, dates, messages, ref names, file names and blob contents"
    ( cd "$bare" && git filter-repo --force --quiet \
        --prune-empty never --prune-degenerate never \
        --name-callback  'import os
return os.environ.get("OPSEC_GIT_NAME", "Anonymous").encode()' \
        --email-callback 'import os
return os.environ.get("OPSEC_GIT_EMAIL", "anonymous@example.invalid").encode()' \
        --commit-callback "commit.author_date = b'$EPOCH +0000'
commit.committer_date = b'$EPOCH +0000'" \
        --tag-callback "if tag.tagger_date: tag.tagger_date = b'$EPOCH +0000'" \
        --message-callback "${pre}return _oh.scrub_message(message)" \
        --refname-callback "${pre}return _oh.scrub_refname(refname)" \
        --filename-callback "${pre}return _oh.scrub_filename(filename)" \
        --blob-callback "${pre}blob.data = _oh.scrub_blob(blob.data)" ) >>"$LOG_FILE" 2>&1 \
      || { degr "git filter-repo failed (see log); stripping .git instead"; rm -rf "$ROOT/.git"; return; }
    rm -rf "$bare/filter-repo"   # contains old->new commit map: links rewritten history to the original
  else
    degr "using git filter-branch fallback (slow: every commit is checked out and scrubbed; install git-filter-repo)"
    local tf=""
    [ -n "$PY" ] && tf="\"$PY\" -I -S \"$HELPER\" tree-filter"
    [ -z "$tf" ] && degr "python3 missing: historical FILE CONTENTS are NOT scrubbed"
    ( cd "$bare" && FILTER_BRANCH_SQUELCH_WARNING=1 git filter-branch -f -d "$WORK/fb-tmp" \
        ${tf:+--tree-filter "$tf"} \
        --env-filter "export GIT_AUTHOR_NAME=\"\$OPSEC_GIT_NAME\" GIT_AUTHOR_EMAIL=\"\$OPSEC_GIT_EMAIL\" GIT_COMMITTER_NAME=\"\$OPSEC_GIT_NAME\" GIT_COMMITTER_EMAIL=\"\$OPSEC_GIT_EMAIL\" GIT_AUTHOR_DATE='@$EPOCH +0000' GIT_COMMITTER_DATE='@$EPOCH +0000'" \
        --msg-filter "\"$PY\" -I -S \"$HELPER\" scrub-stdin" \
        --tag-name-filter cat -- --all ) >>"$LOG_FILE" 2>&1 \
      || { degr "git filter-branch failed; stripping .git instead"; rm -rf "$ROOT/.git"; return; }
    git --git-dir="$bare" for-each-ref --format='%(refname)' refs/original | while IFS= read -r r; do git --git-dir="$bare" update-ref -d "$r"; done
    # annotated tags keep tagger identity/timezone under filter-branch -> convert to lightweight
    git --git-dir="$bare" for-each-ref --format='%(objecttype) %(refname)' refs/tags | while read -r ty r; do
      [ "$ty" = "tag" ] && git --git-dir="$bare" update-ref "$r" "$(git --git-dir="$bare" rev-parse "$r^{commit}")"
    done
  fi
  GD="$bare"
  git --git-dir="$GD" remote 2>/dev/null | while IFS= read -r r; do git --git-dir="$GD" remote remove "$r" 2>/dev/null; done
  # minimal, identity-free config
  local head_ref; head_ref="$(git --git-dir="$GD" symbolic-ref -q HEAD 2>/dev/null || echo refs/heads/main)"
  printf '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = false\n' >"$GD/config"
  rm -rf "$GD/logs" "$GD/hooks" "$GD/info" "$GD/description" "$GD/FETCH_HEAD" "$GD/ORIG_HEAD" "$GD/COMMIT_EDITMSG" \
         "$GD/refs/original" "$GD/refs/stash" "$GD/refs/remotes" "$GD/refs/notes" "$GD/filter-repo" "$GD/rr-cache" \
         "$GD/sequencer" "$GD/gk" "$GD/lfs" "$GD/shallow" "$GD/packed-refs.lock" 2>/dev/null
  mkdir -p "$GD/info" "$GD/hooks"
  git --git-dir="$GD" symbolic-ref HEAD "$head_ref" 2>/dev/null
  git --git-dir="$GD" reflog expire --expire=now --all >/dev/null 2>&1
  git --git-dir="$GD" -c gc.reflogExpire=now -c gc.reflogExpireUnreachable=now gc --prune=now --aggressive --quiet >>"$LOG_FILE" 2>&1
  git --git-dir="$GD" repack -a -d -f -q >>"$LOG_FILE" 2>&1
  git --git-dir="$GD" prune --expire=now >/dev/null 2>&1
  rm -rf "$GD/logs"
  rm -rf "$ROOT/.git" && mv "$GD" "$ROOT/.git" || { degr "could not install rewritten repo"; return; }
  # index with ZEROED stat data (no inode/uid/mtime fingerprint); recipient's git refreshes it
  if git --git-dir="$ROOT/.git" rev-parse -q --verify HEAD >/dev/null 2>&1; then
    git --git-dir="$ROOT/.git" --work-tree="$ROOT" read-tree HEAD 2>>"$LOG_FILE" || rm -f "$ROOT/.git/index"
  fi
  ok "git history rewritten: identity='$GIT_NAME <$GIT_EMAIL>', all dates=$EPOCH_ISO (+0000); reflogs, remotes, hooks, stash, notes removed"
  info "NOTE: the rewritten history reflects COMMITTED content; the working tree is scrubbed separately and will show as modified"
}

layer_junk() {
  section "OS / editor / cache / credential breadcrumbs"
  local list="$WORK/junk.list" n
  : >"$list"
  find "$ROOT" -name .git -prune -o \( -type d \( -name __MACOSX -o -name .Spotlight-V100 -o -name .Trashes -o -name .fseventsd \
      -o -name .TemporaryItems -o -name .DocumentRevisions-V100 -o -name .AppleDB -o -name .AppleDesktop -o -name .AppleDouble \
      -o -name 'Network Trash Folder' -o -name 'Temporary Items' -o -name .vscode -o -name .idea -o -name .vs -o -name .history \
      -o -name .ipynb_checkpoints -o -name __pycache__ -o -name .pytest_cache -o -name .mypy_cache -o -name .ruff_cache \
      -o -name .tox -o -name .nox -o -name .eggs -o -name .cache -o -name .sass-cache -o -name .parcel-cache -o -name .terraform \
      -o -name .vagrant -o -name .gradle -o -name .settings -o -name .fleet -o -name '$RECYCLE.BIN' -o -name 'System Volume Information' \) \
      -prune -print \) >>"$list" 2>/dev/null
  find "$ROOT" -name .git -prune -o -type f -name pyvenv.cfg -print 2>/dev/null | while IFS= read -r f; do dirname "$f"; done >>"$list"
  find "$ROOT" -name .git -prune -o -type f \( -name .DS_Store -o -name Thumbs.db -o -name ehthumbs.db -o -name ehthumbs_vista.db \
      -o -name desktop.ini -o -name Desktop.ini -o -name .directory -o -name .apdisk -o -name $'Icon\r' -o -name .localized \
      -o -name .netrwhist -o -name .viminfo -o -name .lesshst -o -name .bash_history -o -name .zsh_history -o -name .sh_history \
      -o -name .python_history -o -name .node_repl_history -o -name .psql_history -o -name .mysql_history -o -name .sqlite_history \
      -o -name .Rhistory -o -name .wget-hsts -o -name .coverage -o -name '.coverage.*' -o -name CLAUDE.local.md \
      -o -name '*.swp' -o -name '*.swo' -o -name '*.swn' -o -name '*~' -o -name '.#*' -o -name '#*#' -o -name '~$*' \
      -o -name '.~lock.*#' -o -name '*.lnk' -o -name '*.pyc' -o -name '*.pyo' -o -name 'npm-debug.log*' -o -name 'yarn-debug.log*' \
      -o -name 'yarn-error.log*' -o -name '*.dmp' -o -name '*.mdmp' -o -name '*.hprof' -o -name '*.crash' -o -name '*.ips' \
      -o -name '.aider*' -o -name '*.sublime-workspace' -o -name .VolumeIcon.icns -o -name .com.apple.timemachine.donotpresent \) -print >>"$list" 2>/dev/null
  find "$ROOT" -name .git -prune -o -path '*/.claude/settings.local.json' -print >>"$list" 2>/dev/null
  # AppleDouble ._* files: only if they carry the AppleDouble magic 00 05 16 07
  find "$ROOT" -name .git -prune -o -type f -name '._*' -print 2>/dev/null | while IFS= read -r f; do
    [ "$(head -c 4 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n')" = "00051607" ] && printf '%s\n' "$f"
  done >>"$list"
  if [ $KEEP_CREDS -eq 0 ]; then
    find "$ROOT" -name .git -prune -o -type d \( -name .ssh -o -name .gnupg -o -name .aws -o -name .kube -o -name .azure -o -name .docker \) -prune -print >>"$list" 2>/dev/null
    find "$ROOT" -name .git -prune -o -type f \( -name .netrc -o -name _netrc -o -name .pgpass -o -name .git-credentials -o -name id_rsa \
        -o -name id_dsa -o -name id_ecdsa -o -name id_ed25519 -o -name id_ecdsa_sk -o -name id_ed25519_sk -o -name .terraformrc \
        -o -name terraform.rc -o -name '*.p12' -o -name '*.pfx' -o -name '*.ppk' -o -name '*.tfstate' -o -name '*.tfstate.backup' \
        -o \( \( -name .env -o -name '.env.*' \) ! -name .env.example ! -name .env.sample ! -name .env.template ! -name .env.dist \
        ! -name .env.defaults ! -name .env.schema \) \) -print >>"$list" 2>/dev/null
  fi
  sort -u "$list" -o "$list"
  n=0
  while IFS= read -r p; do
    [ -z "$p" ] && continue
    [ -e "$p" ] || [ -L "$p" ] || continue
    case "$p" in "$ROOT"/*) ;; *) continue ;; esac   # paranoia: never delete outside the output tree
    rm -rf "$p" && n=$((n+1)) && printf '    removed %s\n' "${p#"$ROOT"/}" >>"$LOG_FILE"
  done <"$list"
  ok "removed $n breadcrumb file(s)/dir(s) (full list in purge.log)"
}

layer_xattrs() {
  local tag="${1:-}"
  section "Extended attributes / ACLs / file flags $tag"
  if [ $IS_MAC -eq 1 ]; then
    xattr -rc "$ROOT" 2>/dev/null || find "$ROOT" -exec xattr -c {} + 2>/dev/null
    chmod -R -N "$ROOT" 2>/dev/null
    chflags -R nohidden,nouchg,noschg "$ROOT" 2>/dev/null
    local left; left=$(xattr -rl "$ROOT" 2>/dev/null | grep -c ':' || true)
    if [ "${left:-0}" -gt 0 ]; then warn "$left xattr(s) could not be removed (e.g. SIP-protected com.apple.provenance); they are NOT carried by zip -X / tar archives created by this tool"
    else ok "all extended attributes, ACLs and BSD flags cleared"; fi
  else
    if [ -n "$PY" ]; then pyrun xattr-strip --root "$ROOT" | tee -a "$LOG_FILE"
    elif have getfattr && have setfattr; then
      find "$ROOT" -print0 | while IFS= read -r -d '' f; do
        getfattr --absolute-names -h -d -m - "$f" 2>/dev/null | sed -n 's/^\([^#][^=]*\)=.*/\1/p' | while IFS= read -r a; do setfattr -h -x "$a" "$f" 2>/dev/null; done
      done
      ok "extended attributes stripped via setfattr"
    else degr "cannot strip Linux xattrs (need python3 or attr tools)"; fi
    have setfacl && setfacl -R -b "$ROOT" 2>/dev/null
  fi
}

MEDIA_EXIF_EXT="jpg jpeg jpe jfif tif tiff png gif webp heic heif avif jxl dng cr2 cr3 nef arw orf rw2 raf psd mp4 mov m4v m4a 3gp mp3 flac"
AV_EXT="mp4 mov m4v m4a 3gp mkv webm avi mp3 flac ogg opus wav aac"
MAT2_EXT="jpg jpeg png gif tif tiff webp bmp ppm mp3 flac ogg opus wav aiff aif mp4 avi wmv mkv docx xlsx pptx odt ods odp odg epub torrent"

find_by_ext() {  # $1 = space separated ext list ; prints NUL-separated paths outside .git
  local list="$1" e first=1
  set --
  for e in $list; do
    if [ $first -eq 1 ]; then set -- "$@" -iname "*.$e"; first=0; else set -- "$@" -o -iname "*.$e"; fi
  done
  find "$ROOT" -name .git -prune -o -type f \( "$@" \) -print0 2>/dev/null
}

layer_mat2() {
  section "mat2 (broad-format metadata removal)"
  [ $HAVE_MAT2 -eq 1 ] || { info "skipped (mat2 unavailable)"; return; }
  local ext="$MAT2_EXT" inplace=0 n=0 fail=0
  [ $MAT2_PDF -eq 1 ] && ext="$ext pdf"
  mat2 --help 2>&1 | grep -q -- '--inplace' && inplace=1
  while IFS= read -r -d '' f; do
    if [ $inplace -eq 1 ]; then mat2 --inplace "$f" >/dev/null 2>&1 && n=$((n+1)) || fail=$((fail+1))
    else
      if mat2 "$f" >/dev/null 2>&1; then
        local base="${f%.*}" e="${f##*.}"
        [ -f "$base.cleaned.$e" ] && mv -f "$base.cleaned.$e" "$f" && n=$((n+1))
      else fail=$((fail+1)); fi
    fi
  done < <(find_by_ext "$ext")
  ok "mat2 cleaned $n file(s); $fail unsupported/failed (other layers still apply)"
}

layer_ffmpeg() {
  section "ffmpeg (audio/video container metadata, timed-metadata & GPS tracks)"
  [ $HAVE_FFMPEG -eq 1 ] || { info "skipped (ffmpeg unavailable)"; return; }
  local n=0 fail=0 f e tmp
  while IFS= read -r -d '' f; do
    e="${f##*.}"; tmp="${f%.*}.opsec-tmp.$e"
    if ffmpeg -nostdin -v error -y -i "$f" -map '0:v?' -map '0:a?' -map '0:s?' -dn -map_metadata -1 \
         -map_metadata:s:v -1 -map_metadata:s:a -1 -map_chapters -1 -c copy \
         -fflags +bitexact -flags:v +bitexact -flags:a +bitexact "$tmp" >>"$LOG_FILE" 2>&1 && [ -s "$tmp" ]; then
      mv -f "$tmp" "$f" && n=$((n+1))
    else rm -f "$tmp"; fail=$((fail+1)); fi
  done < <(find_by_ext "$AV_EXT")
  ok "ffmpeg remuxed $n file(s) without metadata; $fail failed (left for exiftool)"
}

layer_exiftool() {
  section "exiftool (EXIF / XMP / IPTC / GPS / OffsetTime* / maker notes)"
  [ $HAVE_EXIF -eq 1 ] || { info "skipped (exiftool unavailable; JPEG/PNG/WebP/GIF handled natively by the engine)"; return; }
  local args e
  set -- -q -q -r -overwrite_original -m -i .git -all= -tagsFromFile @ -Orientation
  [ $KEEP_ICC -eq 1 ] && set -- "$@" -ICC_Profile
  for e in $MEDIA_EXIF_EXT; do set -- "$@" -ext "$e"; done
  exiftool "$@" "$ROOT" >>"$LOG_FILE" 2>&1
  local rc=$?
  # second pass: tags that survive -all= in some containers (QuickTime Keys/ItemList, XMP sidecars)
  exiftool -q -q -r -overwrite_original -m -i .git -XMP:all= -QuickTime:Keys:all= -ItemList:all= -UserData:all= \
      -ext mov -ext mp4 -ext m4v -ext m4a -ext 3gp "$ROOT" >>"$LOG_FILE" 2>&1
  find "$ROOT" -name '*_original' -type f -exec rm -f {} + 2>/dev/null
  if [ $rc -le 1 ]; then ok "exiftool stripped metadata (Orientation$( [ $KEEP_ICC -eq 1 ] && echo ' + ICC') preserved)"
  else warn "exiftool reported errors on some files (rc=$rc); see log"; fi
}

layer_engine() {
  section "Deterministic engine: Office/ODF, PDF, archives, images, SVG, notebooks, text (paths, identity, network, secrets, PII, TZ)"
  [ -n "$PY" ] || { degr "python3 missing: engine layer SKIPPED (no text/PII/secret/office/archive scrubbing)"; return; }
  pyrun deep --root "$ROOT" --report "$REPORT_DIR/redactions.tsv" 2>>"$LOG_FILE" | tee -a "$LOG_FILE"
  local rc=${PIPESTATUS[0]}
  [ "$rc" -eq 0 ] || degr "engine exited with status $rc (see log)"
}

layer_gitleaks() {
  section "gitleaks (secret detection -> redaction)"
  [ $HAVE_GITLEAKS -eq 1 ] || { info "skipped (gitleaks unavailable)"; return; }
  [ -n "$PY" ] || { warn "gitleaks needs python3 for redaction; detection only"; }
  local rep="$WORK/gitleaks.json"
  if gitleaks dir --help >/dev/null 2>&1; then
    gitleaks dir "$ROOT" --no-banner --exit-code 0 --report-format json --report-path "$rep" --max-target-megabytes 64 >>"$LOG_FILE" 2>&1
  else
    gitleaks detect --no-git --source "$ROOT" --no-banner --exit-code 0 --report-format json --report-path "$rep" >>"$LOG_FILE" 2>&1
  fi
  if [ -s "$rep" ]; then
    local cnt; cnt=$(grep -c '"RuleID"' "$rep" 2>/dev/null || echo 0)
    info "gitleaks reported $cnt finding(s) (values not logged)"
    [ -n "$PY" ] && pyrun gitleaks-apply --root "$ROOT" --report-json "$rep" --report "$REPORT_DIR/redactions.tsv" 2>>"$LOG_FILE" | tee -a "$LOG_FILE"
  else ok "gitleaks: no findings"; fi
  rm -f "$rep"
}

layer_leftovers() {
  find "$ROOT" \( -name '*_original' -o -name '*.cleaned.*' -o -name '*.opsec-tmp*' -o -name '.opsec-*' \) -type f -exec rm -f {} + 2>/dev/null
}

layer_perms() {
  section "Permissions"
  find "$ROOT" -type d -exec chmod 755 {} + 2>/dev/null
  find "$ROOT" -type f -perm -u+x -exec chmod 755 {} + 2>/dev/null
  find "$ROOT" -type f ! -perm -u+x -exec chmod 644 {} + 2>/dev/null
  ok "normalized to 755 (dirs, executables) / 644 (files); setuid/setgid/sticky bits cleared"
}

layer_timestamps() {
  section "Filesystem timestamps -> $EPOCH_ISO"
  find "$ROOT" -exec touch -h -t "$TOUCH_STAMP" {} + 2>/dev/null || find "$ROOT" -exec touch -t "$TOUCH_STAMP" {} + 2>/dev/null
  if [ $IS_MAC -eq 1 ]; then
    # On APFS/HFS+, utimes() with mtime < birthtime also lowers birthtime. Verify; fall back to SetFile.
    local b; b="$(stat -f %B "$ROOT" 2>/dev/null || echo 0)"
    if [ "$b" != "$EPOCH" ]; then
      if have SetFile; then
        find "$ROOT" -exec SetFile -P -d '01/01/2000 00:00:00' -m '01/01/2000 00:00:00' {} + 2>/dev/null
        ok "birth times set via SetFile"
      else warn "birth time could not be verified as $EPOCH_ISO (install Xcode CLT for SetFile)"; fi
    else ok "birth times reset (verified)"; fi
  fi
  ok "atime/mtime of every file, dir and symlink set to $EPOCH_ISO (ctime cannot be set from userland and is not carried by archives)"
}

package_dir() {  # $1 dir  $2 fmt  $3 name  $4 out
  section "Deterministic archive ($2)"
  local src="$1" fmt="$2" name="$3" out="$4"
  if [ -e "$out" ]; then die "archive already exists: $out"; fi
  if [ -n "$PY" ]; then
    pyrun package --root "$src" --out "$out" --fmt "$fmt" --name "$name" | tee -a "$LOG_FILE"
  else
    local stage="$WORK/pkg"; mkdir -p "$stage"; cp -R "$src" "$stage/$name"
    find "$stage" -exec touch -h -t "$TOUCH_STAMP" {} + 2>/dev/null
    if [ "$fmt" = "zip" ]; then (cd "$stage" && zip -q -X -r -D "$out" "$name") || die "zip failed"
    else
      if tar --version 2>/dev/null | grep -q GNU; then
        (cd "$stage" && tar --sort=name --mtime="@$EPOCH" --owner=0 --group=0 --numeric-owner --format=gnu -cf - "$name" | gzip -n -9 >"$out")
      else
        (cd "$stage" && tar --uid 0 --gid 0 --uname '' --gname '' --no-xattrs --no-acls --no-fflags --no-mac-metadata --format ustar -cf - "$name" | gzip -n -9 >"$out")
      fi
    fi
  fi
  touch -t "$TOUCH_STAMP" "$out" 2>/dev/null
  [ $IS_MAC -eq 1 ] && xattr -c "$out" 2>/dev/null
  ok "archive: $out"
  info "archive contains: fixed 2000-01-01 timestamps, uid/gid 0, no owner names, no xattrs, sorted entries"
}

run_audit() {
  [ $NO_AUDIT -eq 1 ] && { info "audit skipped (--no-audit)"; AUDIT_RC=0; return; }
  section "Post-purge audit"
  if [ -z "$PY" ] || [ ! -f "$AUDIT_PY" ]; then degr "audit.py or python3 unavailable; run it manually"; AUDIT_RC=9; return; fi
  set -- "$ROOT" --json "$REPORT_DIR/audit.json"
  local t f d
  for t in ${REDACT_TERMS[@]+"${REDACT_TERMS[@]}"}; do set -- "$@" --redact-term "$t"; done
  for f in ${REDACT_FILES[@]+"${REDACT_FILES[@]}"}; do set -- "$@" --redact-file "$f"; done
  for d in ${INTERNAL_DOMAINS[@]+"${INTERNAL_DOMAINS[@]}"}; do set -- "$@" --internal-domain "$d"; done
  for d in ${ALLOW_EMAIL_DOMAINS[@]+"${ALLOW_EMAIL_DOMAINS[@]}"}; do set -- "$@" --allow-email-domain "$d"; done
  "$PY" -I -S "$AUDIT_PY" "$@" | tee "$REPORT_DIR/audit.txt"
  AUDIT_RC=${PIPESTATUS[0]}
}

# ============================================================================
#  Main
# ============================================================================
TS="$(date -u +%Y%m%dT%H%M%SZ)"
case "$MODE" in
  purge|dryrun)
    if [ -z "$OUT" ]; then OUT="${TARGET_ABS}_purged_${TS}"; fi
    case "$OUT" in /*) ;; *) OUT="$(pwd -P)/$OUT" ;; esac
    OUT="${OUT%/}"
    case "$OUT/" in "$TARGET_ABS"/*) [ -d "$TARGET_ABS" ] && { echo "error: --out must not be inside the target" >&2; exit 2; } ;; esac
    [ "$OUT" = "$TARGET_ABS" ] && { echo "error: --out must differ from target" >&2; exit 2; }
    ROOT="$OUT"
    ;;
  rescrub|package)
    [ -d "$TARGET_ABS" ] || { echo "error: $MODE expects a directory" >&2; exit 2; }
    case "$(basename "$TARGET_ABS")" in
      *_purged_*) ;;
      *) echo "error: refusing $MODE on '$TARGET_ABS': not a *_purged_* output directory (in-place edits are only allowed on purge outputs)" >&2; exit 2 ;;
    esac
    ROOT="$TARGET_ABS"; OUT="$TARGET_ABS"
    ;;
esac
REPORT_DIR="${OUT}.opsec-report"

if [ "$MODE" = "dryrun" ]; then
  echo "opsec-purge $VERSION -- DRY RUN (nothing will be written)"
  echo "target : $TARGET_ABS"
  echo "output : $OUT  (report: $REPORT_DIR)"
  echo "vcs    : $VCS_MODE"
  check_deps
  section "Inventory"
  printf '  files: %s   dirs: %s   size: %s\n' "$(find "$TARGET_ABS" -type f 2>/dev/null | wc -l | tr -d ' ')" \
    "$(find "$TARGET_ABS" -type d 2>/dev/null | wc -l | tr -d ' ')" "$(du -sh "$TARGET_ABS" 2>/dev/null | cut -f1)"
  printf '  git repos: %s   other VCS: %s   symlinks: %s\n' "$(find "$TARGET_ABS" -name .git -prune -print 2>/dev/null | wc -l | tr -d ' ')" \
    "$(find "$TARGET_ABS" \( -name .hg -o -name .svn -o -name .bzr \) -prune -print 2>/dev/null | wc -l | tr -d ' ')" \
    "$(find "$TARGET_ABS" -type l 2>/dev/null | wc -l | tr -d ' ')"
  printf '  OS/editor junk (sample): %s\n' "$(find "$TARGET_ABS" \( -name .DS_Store -o -name '._*' -o -name Thumbs.db -o -name desktop.ini -o -name __MACOSX -o -name .vscode -o -name .idea -o -name '*.swp' -o -name '__pycache__' \) -print 2>/dev/null | wc -l | tr -d ' ')"
  printf '  credential-like files: %s\n' "$(find "$TARGET_ABS" \( -name .env -o -name '.env.*' -o -name id_rsa -o -name id_ed25519 -o -name '*.pem' -o -name '*.p12' -o -name '*.pfx' -o -name '*.tfstate' -o -name .netrc \) -print 2>/dev/null | wc -l | tr -d ' ')"
  echo "  by extension (top 15):"
  find "$TARGET_ABS" -name .git -prune -o -type f -print 2>/dev/null | sed -n 's/.*\.\([A-Za-z0-9]\{1,8\}\)$/\1/p' | tr 'A-Z' 'a-z' | sort | uniq -c | sort -rn | head -15 | sed 's/^/    /'
  exit 0
fi

if [ "$MODE" = "package" ]; then
  mkdir -p "$REPORT_DIR" && chmod 700 "$REPORT_DIR"; LOG_FILE="$REPORT_DIR/purge.log"
  [ -n "$ARCHIVE_NAME" ] || ARCHIVE_NAME="$(basename "$TARGET_ABS" | sed 's/_purged_[0-9TZ]*$//')"
  ARCHIVE_NAME="$(printf '%s' "$ARCHIVE_NAME" | tr -c 'A-Za-z0-9._-' '_')"
  if [ $IS_MAC -eq 1 ]; then xattr -rc "$ROOT" 2>/dev/null; fi
  find "$ROOT" -exec touch -h -t "$TOUCH_STAMP" {} + 2>/dev/null
  ext="zip"; [ "$ARCHIVE_FMT" = "tgz" ] && ext="tar.gz"
  package_dir "$ROOT" "$ARCHIVE_FMT" "$ARCHIVE_NAME" "$(dirname "$ROOT")/${ARCHIVE_NAME}.${ext}"
  exit 0
fi

if [ "$MODE" = "purge" ] && [ -e "$OUT" ]; then echo "error: output already exists: $OUT" >&2; exit 2; fi
if [ -e "$REPORT_DIR" ] && [ "$MODE" = "purge" ]; then echo "error: report dir already exists: $REPORT_DIR" >&2; exit 2; fi
mkdir -p "$REPORT_DIR" && chmod 700 "$REPORT_DIR" || { echo "error: cannot create $REPORT_DIR" >&2; exit 1; }
LOG_FILE="$REPORT_DIR/purge.log"
_emit "opsec-purge $VERSION  mode=$MODE  vcs=$VCS_MODE  started=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
_emit "target : $TARGET_ABS"
_emit "output : $OUT"
_emit "report : $REPORT_DIR   (kept OUTSIDE the output; never ship it)"

check_deps
collect_identity
build_opts_json

if [ "$MODE" = "purge" ]; then
  clone_target
  layer_specials
  layer_vcs
else
  section "Rescrub (in place on purge output)"
  layer_specials
  [ -d "$ROOT/.git" ] && info "existing .git left as-is during rescrub"
fi
layer_junk
layer_xattrs "(pass 1)"
layer_mat2
layer_ffmpeg
layer_exiftool
layer_engine
layer_gitleaks
layer_leftovers
layer_junk
layer_xattrs "(pass 2)"
layer_perms
layer_timestamps

AUDIT_RC=0
run_audit

section "Summary"
_emit "output        : $OUT"
_emit "report dir    : $REPORT_DIR  (purge.log, redactions.tsv, audit.txt/json)"
_emit "warnings      : $WARN_COUNT"
if [ $AUDIT_RC -eq 0 ]; then _emit "audit         : PASS"
elif [ $AUDIT_RC -eq 9 ]; then _emit "audit         : NOT RUN"
else _emit "audit         : FAIL (exit $AUDIT_RC) -- review $REPORT_DIR/audit.txt"; fi

if [ -n "$ARCHIVE_FMT" ]; then
  if [ $AUDIT_RC -eq 0 ]; then
    [ -n "$ARCHIVE_NAME" ] || ARCHIVE_NAME="$(basename "$TARGET_ABS")"
    ARCHIVE_NAME="$(printf '%s' "$ARCHIVE_NAME" | tr -c 'A-Za-z0-9._-' '_')"
    ext="zip"; [ "$ARCHIVE_FMT" = "tgz" ] && ext="tar.gz"
    package_dir "$ROOT" "$ARCHIVE_FMT" "$ARCHIVE_NAME" "$(dirname "$ROOT")/${ARCHIVE_NAME}.${ext}"
  else
    warn "archive NOT created because the audit did not pass; fix findings then run: purge.sh --package \"$OUT\" --archive $ARCHIVE_FMT"
  fi
fi

_emit ""
_emit "NEXT: manual contextual review of $OUT (names, org references, comments), then:"
_emit "      python3 \"$AUDIT_PY\" \"$OUT\""
_emit "      The output folder name contains the purge time; rename it or use --package before sharing."
if [ $DEGRADED -eq 1 ] || { [ $AUDIT_RC -ne 0 ] && [ $AUDIT_RC -ne 9 ]; }; then exit 3; fi
exit 0
