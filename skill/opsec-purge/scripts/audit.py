#!/usr/bin/env python3
# =============================================================================
#  opsec-purge / audit.py
#  Standalone forensic verifier for a sanitized directory. Python 3.8+ stdlib
#  only; uses exiftool, qpdf, git and gitleaks opportunistically if installed.
#
#  It is deliberately independent of purge.sh (separate implementation) so a
#  blind spot in the sanitizer is less likely to be shared by the verifier.
#
#  Usage:  audit.py <dir> [--fail-on critical|high|medium|low] [--json FILE]
#                         [--redact-term T ...] [--redact-file F]
#                         [--internal-domain D ...] [--allow-email-domain D ...]
#                         [--no-git-history] [--max-examples N]
#  Exit:   0 PASS | 1 FAIL | 2 usage error
#
#  Read-only with one exception: access times that the audit itself disturbs
#  are restored afterwards (the purge sets them to a fixed epoch).
# =============================================================================
import argparse, collections, datetime, gzip, io, ipaddress, json, os, re, shutil, stat, struct
import subprocess, sys, tarfile, tempfile, zipfile

VERSION = "1.1.0"
EPOCH = 946684800
SEVS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
RANK = {s: i for i, s in enumerate(SEVS)}
MAX_SCAN = 64 * 1024 * 1024
MAX_NEST = 4
ZIP_OK_DT = {(2000, 1, 1, 0, 0, 0), (1980, 1, 1, 0, 0, 0)}

GENERIC_ACCOUNTS = {"root", "admin", "administrator", "user", "users", "ubuntu", "debian", "ec2-user", "centos",
                    "fedora", "runner", "vagrant", "pi", "guest", "test", "dev", "developer", "owner", "default",
                    "public", "shared", "nobody", "daemon", "www-data", "build", "builder", "jenkins", "docker",
                    "node", "app", "claude", "localhost", "host", "all users", "default user", "defaultapppool"}
GENERIC_HOSTS = {"localhost", "localhost.localdomain", "host", "ubuntu", "debian", "raspberrypi", "kali", "macbook",
                 "macbook-pro", "macbook-air", "imac", "mac", "linux", "desktop", "laptop", "pc"}
FILE_TLDS = {"png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "bmp", "js", "mjs", "cjs", "ts", "tsx", "jsx", "css",
             "scss", "less", "json", "html", "htm", "txt", "py", "rb", "go", "rs", "java", "kt", "swift", "cpp", "hpp",
             "xml", "yml", "yaml", "toml", "lock", "map", "woff", "woff2", "ttf", "otf", "pdf", "zip", "gz", "tar",
             "mp4", "mov", "mp3", "wav", "vue", "svelte", "php", "sh", "cfg", "ini", "log", "csv", "tsv", "wasm"}
EMAIL_ALLOW = {"example.com", "example.org", "example.net", "example.invalid", "invalid", "test", "localhost",
               "example", "domain.com", "email.com"}
CODE_HOST_GIT = {"github.com", "gitlab.com", "bitbucket.org", "ssh.dev.azure.com", "vs-ssh.visualstudio.com",
                 "codeberg.org", "git.sr.ht"}
CODE_OBJ = {"self", "this", "cls", "super", "np", "torch", "tf", "jnp", "jax", "math", "os"}

JUNK_FILES = {".DS_Store", "Thumbs.db", "ehthumbs.db", "ehthumbs_vista.db", "desktop.ini", "Desktop.ini", ".directory",
              ".apdisk", "Icon\r", ".localized", ".netrwhist", ".viminfo", ".lesshst", ".bash_history", ".zsh_history",
              ".sh_history", ".python_history", ".node_repl_history", ".psql_history", ".mysql_history",
              ".sqlite_history", ".Rhistory", ".wget-hsts", ".coverage", "CLAUDE.local.md", ".VolumeIcon.icns"}
JUNK_RE = re.compile(r"^(?:.*\.sw[pon]|.*~|\.#.*|#.*#|~\$.*|\.~lock\..*#|.*\.lnk|.*\.py[co]|npm-debug\.log.*|"
                     r"yarn-(?:debug|error)\.log.*|.*\.(?:dmp|mdmp|hprof|crash|ips)|\.aider.*|.*\.sublime-workspace|\.coverage\..*)$")
JUNK_DIRS = {"__MACOSX", ".Spotlight-V100", ".Trashes", ".fseventsd", ".TemporaryItems", ".DocumentRevisions-V100",
             ".AppleDB", ".AppleDesktop", ".AppleDouble", "Network Trash Folder", "Temporary Items", ".vscode", ".idea",
             ".vs", ".history", ".ipynb_checkpoints", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
             ".tox", ".nox", ".eggs", ".cache", ".sass-cache", ".parcel-cache", ".terraform", ".vagrant", ".gradle",
             ".settings", ".fleet", "$RECYCLE.BIN", "System Volume Information"}
VCS_OTHER = {".hg", ".svn", ".bzr", "_darcs", "CVS", ".fslckout", "_FOSSIL_"}
CRED_FILES = {".netrc", "_netrc", ".pgpass", ".git-credentials", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
              "id_ecdsa_sk", "id_ed25519_sk", ".terraformrc", "terraform.rc", ".env"}
CRED_RE = re.compile(r"^(?:.*\.(?:p12|pfx|ppk|tfstate|tfstate\.backup)|\.env\..+)$")
CRED_KEEP = {".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults", ".env.schema"}
CRED_DIRS = {".ssh", ".gnupg", ".aws", ".kube", ".azure", ".docker"}

OOXML = {"docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xltm", "xlsb", "pptx", "pptm", "potx", "potm",
         "ppsx", "ppsm", "vsdx", "vsdm"}
ODF = {"odt", "ods", "odp", "odg", "odf", "ott", "ots", "otp", "otg"}
PACKAGES = {"jar", "war", "ear", "apk", "aab", "ipa", "whl", "egg", "nupkg", "vsix", "xpi", "crx", "appx", "msix",
            "aar", "kmz", "sketch", "fig"}
EXIF_EXT = ["jpg", "jpeg", "jpe", "jfif", "tif", "tiff", "png", "gif", "webp", "heic", "heif", "avif", "jxl", "dng",
            "cr2", "cr3", "nef", "arw", "orf", "rw2", "raf", "psd", "mp4", "mov", "m4v", "m4a", "3gp", "mp3", "flac",
            "wav", "aiff", "mkv", "webm", "avi", "pdf", "svg", "epub"]
OPAQUE = {"heic", "heif", "avif", "tif", "tiff", "dng", "cr2", "cr3", "nef", "arw", "orf", "rw2", "raf", "psd", "mp4",
          "mov", "m4v", "m4a", "3gp", "mkv", "webm", "avi", "mp3", "flac", "wav", "aiff"}
UNSCANNABLE = {"7z", "rar", "dmg", "iso", "msg", "doc", "xls", "ppt", "sqlite", "sqlite3", "db", "pst", "ost", "vmdk",
               "qcow2", "vdi", "bz2", "xz"}


# --------------------------------------------------------------------------- findings
class Findings:
    def __init__(self, max_examples):
        self.items = collections.OrderedDict()
        self.max_examples = max_examples

    def add(self, sev, cat, where, detail):
        key = (sev, cat, detail if len(detail) < 160 else detail[:157] + "...")
        e = self.items.get(key)
        if e is None:
            e = self.items[key] = {"severity": sev, "category": cat, "detail": key[2], "count": 0, "examples": []}
        e["count"] += 1
        if len(e["examples"]) < self.max_examples and where not in e["examples"]:
            e["examples"].append(where)

    def by_sev(self):
        out = collections.defaultdict(list)
        for e in self.items.values():
            out[e["severity"]].append(e)
        return out

    def worst(self):
        ranks = [RANK[e["severity"]] for e in self.items.values()]
        return min(ranks) if ranks else RANK["INFO"]


F = None
TOOLS = {}
CTX = {}


def mask(s):
    s = s if isinstance(s, str) else s.decode("utf-8", "replace")
    return (s[:4] + "..." + "[%d chars]" % len(s)) if len(s) > 8 else "***"


def show(b, n=80):
    s = b.decode("utf-8", "replace") if isinstance(b, bytes) else str(b)
    s = s.replace("\n", "\\n").replace("\r", "\\r").replace("\t", " ")
    return s if len(s) <= n else s[: n - 3] + "..."


def ext_of(name):
    n = name.lower()
    for s in (".tar.gz", ".tar.bz2", ".tar.xz"):
        if n.endswith(s):
            return s[1:]
    return n.rsplit(".", 1)[-1] if "." in n else ""


def lineno(data, pos):
    return data.count(b"\n", 0, pos) + 1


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


# --------------------------------------------------------------------------- identity
def sh(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def discover_identity(a):
    ident = collections.defaultdict(set)
    u = os.environ.get("USER") or os.environ.get("LOGNAME") or sh(["id", "-un"])
    for v in (u, os.environ.get("SUDO_USER", "")):
        if v:
            ident["user"].add(v)
    if sys.platform == "darwin":
        ident["fullname"].add(sh(["id", "-F"]))
        for k in ("ComputerName", "LocalHostName", "HostName"):
            ident["host"].add(sh(["scutil", "--get", k]))
        for line in sh(["scutil", "--dns"]).splitlines():
            if "search domain" in line:
                ident["domain"].add(line.split()[-1])
    else:
        try:
            import pwd
            ident["fullname"].add(pwd.getpwnam(u).pw_gecos.split(",")[0])
        except Exception:
            pass
    for h in (sh(["hostname"]), sh(["hostname", "-s"]), os.uname().nodename if hasattr(os, "uname") else ""):
        ident["host"].add(h)
    fq = sh(["hostname", "-f"])
    if "." in fq:
        ident["domain"].add(fq.split(".", 1)[1])
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                p = line.split()
                if p and p[0] in ("search", "domain"):
                    ident["domain"].update(p[1:])
    except OSError:
        pass
    if shutil.which("git"):
        ident["gitname"].add(sh(["git", "config", "--global", "user.name"]))
        ident["gitemail"].add(sh(["git", "config", "--global", "user.email"]))
    for t in a.redact_term or []:
        ident["term"].add(t)
    for fpath in a.redact_file or []:
        with open(fpath, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    ident["term"].add(line)
    for d in a.internal_domain or []:
        ident["domain"].add(d)
    for k in list(ident):
        ident[k] = {v.strip() for v in ident[k] if v and v.strip()}
    ident["domain"] -= {"local", "localdomain", "lan", "home", "home.arpa", "domain", "example.com", "internal"}
    return ident


def build_identity_patterns(ident):
    pats = []   # (severity, category, compiled bytes regex, label)
    for v in ident.get("term", ()):
        if len(v) >= 3:
            pats.append(("HIGH", "redact_term", re.compile(re.escape(v.encode()), re.I), v))
    for v in ident.get("user", ()):
        if v.lower() not in GENERIC_ACCOUNTS and len(v) >= 3:
            pats.append(("HIGH", "local_username", re.compile(rb"(?<![A-Za-z0-9])" + re.escape(v.encode()) + rb"(?![A-Za-z0-9])"), v))
    for v in ident.get("fullname", set()) | ident.get("gitname", set()):
        toks = [x for x in re.split(r"[\s._,-]+", v) if x]
        if len(toks) >= 2:
            pats.append(("HIGH", "real_name", re.compile(rb"(?<![A-Za-z0-9])" + rb"[ ._-]?".join(re.escape(t.encode()) for t in toks) + rb"(?![A-Za-z0-9])", re.I), v))
        elif len(toks) == 1 and len(toks[0]) >= 4 and toks[0].lower() not in GENERIC_ACCOUNTS:
            pats.append(("HIGH", "real_name", re.compile(rb"(?<![A-Za-z0-9])" + re.escape(toks[0].encode()) + rb"(?![A-Za-z0-9])"), v))
    for v in ident.get("gitemail", ()):
        pats.append(("HIGH", "git_identity_email", re.compile(re.escape(v.encode()), re.I), v))
    for v in ident.get("host", ()):
        if len(v) >= 3 and v.lower() not in GENERIC_HOSTS:
            pats.append(("HIGH", "local_hostname", re.compile(rb"(?<![A-Za-z0-9-])" + re.escape(v.encode()) + rb"(?![A-Za-z0-9-])", re.I), v))
    for d in ident.get("domain", ()):
        d = d.strip(".")
        if "." in d:
            pats.append(("HIGH", "internal_domain", re.compile(rb"(?<![A-Za-z0-9-])" + re.escape(d.encode()) + rb"(?![A-Za-z0-9-])", re.I), d))
    return pats


# --------------------------------------------------------------------------- content rules
SECRET_RULES = [
    ("CRITICAL", "private_key", rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----\s*(?!REDACTED)[A-Za-z0-9+/=\r\n:,-]{40,}"),
    ("CRITICAL", "aws_access_key_id", rb"(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA|A3T[A-Z0-9])[A-Z0-9]{16}(?![A-Z0-9])"),
    ("CRITICAL", "aws_secret_access_key", rb"(?i)aws_?secret_?(?:access_?)?key[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"),
    ("CRITICAL", "github_token", rb"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
    ("CRITICAL", "gitlab_token", rb"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("CRITICAL", "slack_token", rb"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    ("CRITICAL", "slack_webhook", rb"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,}"),
    ("CRITICAL", "discord_webhook", rb"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"),
    ("CRITICAL", "stripe_key", rb"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}"),
    ("HIGH", "stripe_test_or_publishable_key", rb"\b(?:pk_(?:live|test)|sk_test|rk_test)_[A-Za-z0-9]{16,}"),
    ("CRITICAL", "google_api_key", rb"\bAIza[0-9A-Za-z_-]{35}"),
    ("CRITICAL", "google_oauth_token", rb"\bya29\.[0-9A-Za-z_-]{20,}"),
    ("CRITICAL", "anthropic_key", rb"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("CRITICAL", "openai_key", rb"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}"),
    ("CRITICAL", "huggingface_token", rb"\bhf_[A-Za-z0-9]{30,}"),
    ("CRITICAL", "npm_token", rb"\bnpm_[A-Za-z0-9]{36}\b"),
    ("CRITICAL", "pypi_token", rb"\bpypi-[A-Za-z0-9_-]{50,}"),
    ("CRITICAL", "sendgrid_key", rb"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),
    ("CRITICAL", "twilio_key", rb"\bSK[0-9a-fA-F]{32}\b"),
    ("CRITICAL", "mailgun_key", rb"\bkey-[0-9a-f]{32}\b"),
    ("CRITICAL", "shopify_token", rb"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b"),
    ("CRITICAL", "digitalocean_token", rb"\bdo[opr]_v1_[a-f0-9]{64}\b"),
    ("CRITICAL", "telegram_bot_token", rb"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"),
    ("CRITICAL", "azure_storage_key", rb"AccountKey=(?!REDACTED)[A-Za-z0-9+/=]{40,}"),
    ("HIGH", "jwt", rb"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("HIGH", "npm_authtoken", rb"_authToken\s*=\s*(?!REDACTED)[^\s$]{8,}"),
    ("HIGH", "url_credentials", rb"\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^/\s:@'\"<>]{1,128}:(?!REDACTED@)(?!\$)[^/\s@'\"<>]{1,256}@"),
    ("HIGH", "secret_assignment", rb"(?i)(?:password|passwd|pwd|secret|client_secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|bearer|token|private[_-]?key)[\"']?\s*[:=]\s*([\"'])(?!REDACTED|\$\{|\{\{)[^\"'\s]{6,}\1"),
    ("HIGH", "env_secret_line", rb"(?m)^\s*(?:export\s+)?[A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL)[A-Za-z0-9_]*\s*=\s*(?!REDACTED)[^\s#'\"$<{][^\s#]{5,}"),
    ("HIGH", "auth_header", rb"(?i)Authorization:\s*(?:Bearer|Basic|Token)\s+(?!REDACTED)[A-Za-z0-9._~+/=-]{12,}"),
]
SECRET_RULES = [(s, c, re.compile(p)) for s, c, p in SECRET_RULES]

PATH_LB = rb"(?:^|(?<=[\s\"'`=(\[{,;<>|@])|(?<=file://)|(?<=/mnt/[a-z])|(?<=[A-Za-z]:))"
HOME_RULES = [
    re.compile(PATH_LB + rb"/Users/([^/\s\"'`<>:;,|\\)\]}]+)", re.M),
    re.compile(PATH_LB + rb"/(?:var/)?home/([^/\s\"'`<>:;,|\\)\]}]+)", re.M),
    re.compile(rb"(?i)(?:\b[a-z]:|%SystemDrive%|%HOMEDRIVE%)(?:\\{1,4}|/)Users(?:\\{1,4}|/)([^\\/\r\n\"'<>|:*?]+(?=[\\/])|[^\\/\r\n\"'<>|:*?\s]+)"),
    re.compile(rb"(?i)(?:%2FUsers%2F|%2Fhome%2F)([^%/\s\"'&]+)"),
]
MISC_RULES = [
    ("MEDIUM", "macos_per_user_tmpdir", re.compile(rb"/var/folders/[A-Za-z0-9_+-]{2}/[A-Za-z0-9_+-]{8,48}/[TCX]/")),
    ("MEDIUM", "cloud_sync_folder_with_org_or_account", re.compile(rb"OneDrive - [^\\/\r\n\"'<>]{2,60}(?=[\\/])|(?:OneDrive|GoogleDrive|Dropbox)-[^\\/\r\n\"'<>]{2,60}(?=[\\/])|Dropbox \([^)\r\n]{2,60}\)")),
    ("MEDIUM", "windows_sid", re.compile(rb"\bS-1-5-21-\d{6,10}-\d{6,10}-\d{6,10}-\d{3,6}\b")),
    ("MEDIUM", "aws_account_id", re.compile(rb"arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:(?!123456789012)\d{12}:|(?<!\d)(?!123456789012)\d{12}\.dkr\.ecr\.")),
    ("MEDIUM", "internal_tld_host", re.compile(rb"(?i)(?<![A-Za-z0-9.-])[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:internal|corp|lan|intranet|localdomain|home\.arpa)(?![A-Za-z0-9-]|\.[A-Za-z])")),
    ("MEDIUM", "mdns_hostname", re.compile(rb"(?i)(?<![A-Za-z0-9.-])[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+\.local(?![A-Za-z0-9-])")),
    ("HIGH", "device_hostname", re.compile(rb"(?<![A-Za-z0-9-])[A-Za-z0-9]+(?:(?:'|\xe2\x80\x99)s[ -]|s?-)(?:MacBook(?:[ -](?:Pro|Air))?|iMac(?:[ -]Pro)?|Mac[ -](?:mini|Studio|Pro)|iPhone|iPad|ThinkPad|Surface|XPS|Galaxy|Pixel)(?![A-Za-z0-9-])")),
    ("MEDIUM", "windows_default_hostname", re.compile(rb"\b(?:DESKTOP|LAPTOP|WIN)-[A-Z0-9]{7,8}\b")),
    ("MEDIUM", "internal_url_host", re.compile(rb"(?i)://(?:[^/\s@\"'<>]*@)?(?![^/\s:]*internal\.example)(?:[A-Za-z0-9-]+\.)*(?:internal|corp|intranet|intra|lan|localdomain|private)(?:\.[A-Za-z0-9-]+)*(?=[:/\s\"'<>)?#]|$)", re.M)),
    ("LOW", "mounted_volume_name", re.compile(rb"(?<![A-Za-z0-9])/Volumes/(?!Macintosh HD\b)[^/\s\"'<>]{2,40}")),
    ("LOW", "iana_timezone_name", re.compile(rb"\b(?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific)/[A-Z][A-Za-z_+-]+(?:/[A-Z][A-Za-z_+-]+)?\b")),
]
EMAIL_RE = re.compile(rb"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64})@((?:[A-Za-z0-9-]{1,63}\.)+([A-Za-z]{2,24}))(?![A-Za-z0-9-])")
IP4_RE = re.compile(rb"(?<![0-9A-Za-z.])((?:\d{1,3}\.){3}\d{1,3})(?:/(\d{1,2}))?(?![0-9A-Za-z]|\.\d)")
IP6_RE = re.compile(rb"(?i)(?<![0-9a-f:])((?:[0-9a-f]{1,4})?(?::[0-9a-f]{0,4}){2,7})(?:%[A-Za-z0-9._-]+)?(?![0-9a-f:])")
MAC_RE = re.compile(rb"(?<![0-9A-Fa-f:-])([0-9A-Fa-f]{2})([:-])((?:[0-9A-Fa-f]{2}\2){4}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:-])")
PHONE_RES = [re.compile(rb"(?<![\w+/=.#-])\+\d{1,3}(?:[ .-]?\(?\d{1,4}\)?){1,4}[ .-]?\d{2,4}(?![\w-])"),
             re.compile(rb"(?<![\w.+-])\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?![\w-])")]
TZ_RES = [
    re.compile(rb"(?<!\d)\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d{1,9})? ?([+-])(\d{2}):?(\d{2})(?![\d:])"),
    re.compile(rb"\b(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), )?\d{1,2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}(?::\d{2})? ([+-])(\d{2})(\d{2})\b"),
    re.compile(rb"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}\d{1,2} \d{2}:\d{2}:\d{2} \d{4} ([+-])(\d{2})(\d{2})\b"),
    re.compile(rb"\[\d{2}/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/\d{4}:\d{2}:\d{2}:\d{2} ([+-])(\d{2})(\d{2})\]"),
    re.compile(rb"D:\d{14}([+-])(\d{2})'(\d{2})'?"),
]
PRIV4 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16")]
GENERIC_CIDRS = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "0.0.0.0/0", "0.0.0.0/8"}


def scan_content(data, where, per_cat_cap=6):
    """Scan bytes as text for every leak class. `where` is a display label."""
    kind = classify(data)
    if kind == "utf16":
        try:
            data = data[2:].decode("utf-16-le" if data[:2] == b"\xff\xfe" else "utf-16-be").encode("utf-8")
        except UnicodeDecodeError:
            return
    elif kind == "binary":
        scan_binary(data, where)
        return
    hits = collections.Counter()

    def rep(sev, cat, pos, detail):
        if hits[cat] >= per_cat_cap:
            return
        hits[cat] += 1
        F.add(sev, cat, "%s:%d" % (where, lineno(data, pos)), detail)

    for sev, cat, rx in SECRET_RULES:
        for m in rx.finditer(data):
            if b"REDACTED" in m.group(0):
                continue
            rep(sev, cat, m.start(), "secret material (%s)" % mask(m.group(0)))
    for sev, cat, rx, label in CTX["identity"]:
        for m in rx.finditer(data):
            rep(sev, cat, m.start(), "matches local identity value %r" % label)
    for rx in HOME_RULES:
        for m in rx.finditer(data):
            name = m.group(1).decode("utf-8", "replace").strip()
            if name.lower() in GENERIC_ACCOUNTS or not name:
                continue
            rep("HIGH", "home_directory_path", m.start(), "home path exposes account name %r" % name)
    for sev, cat, rx in MISC_RULES:
        for m in rx.finditer(data):
            if cat == "internal_tld_host" and m.group(0).lower().endswith(b".internal.example"):
                continue
            rep(sev, cat, m.start(), show(m.group(0)))
    allow = CTX["email_allow"]
    for m in EMAIL_RE.finditer(data):
        local, dom, tld = m.group(1).decode(), m.group(2).decode().lower(), m.group(3).decode().lower()
        if tld in FILE_TLDS or dom.split(".")[0] in CODE_OBJ or dom.endswith(".example"):
            continue
        if any(dom == x or dom.endswith("." + x) for x in allow):
            continue
        if local.lower() == "git" and dom in CODE_HOST_GIT:
            continue
        rep("MEDIUM", "email_address", m.start(), show(m.group(0)))
    for m in IP4_RE.finditer(data):
        try:
            ip = ipaddress.IPv4Address(m.group(1).decode())
        except ValueError:
            continue
        if not any(ip in n for n in PRIV4):
            continue
        if m.group(2) and "%s/%s" % (m.group(1).decode(), int(m.group(2))) in GENERIC_CIDRS:
            continue
        rep("MEDIUM", "private_ip_address", m.start(), show(m.group(0)))
    for m in IP6_RE.finditer(data):
        s = m.group(1).decode()
        if s.count(":") < 2:
            continue
        try:
            ip = ipaddress.IPv6Address(s)
        except ValueError:
            continue
        if ip in ipaddress.ip_network("2001:db8::/32"):
            continue
        if ip.is_link_local or ip in ipaddress.ip_network("fc00::/7") or ip.packed[11:13] == b"\xff\xfe":
            rep("MEDIUM", "identifying_ipv6", m.start(), show(m.group(0)))
    for m in MAC_RE.finditer(data):
        full = m.group(0).lower()
        sep = m.group(2)
        flat = full.replace(sep, b"")
        if flat in (b"000000000000", b"ffffffffffff") or flat.startswith(b"00005e0053") or int(m.group(1), 16) & 1:
            continue
        rep("MEDIUM", "mac_address", m.start(), show(m.group(0)))
    for rx in PHONE_RES:
        for m in rx.finditer(data):
            digits = re.sub(rb"\D", b"", m.group(0))
            if not 10 <= len(digits) <= 15 or b"5550100" in digits:
                continue
            if not m.group(0).startswith(b"+") and (digits[:1] in (b"0", b"1") or digits[3:4] in (b"0", b"1") or digits[3:6] == b"555"):
                continue
            rep("LOW", "phone_number", m.start(), show(m.group(0)))
    for rx in TZ_RES:
        for m in rx.finditer(data):
            sign, hh, mm = m.group(1), m.group(2), m.group(3)
            if hh == b"00" and mm == b"00":
                continue
            rep("MEDIUM", "timestamp_with_utc_offset", m.start(), "timezone offset %s%s:%s in %s" % (sign.decode(), hh.decode(), mm.decode(), show(m.group(0), 40)))


def scan_binary(data, where):
    """Binary blobs: look for identity/path strings in ASCII and UTF-16LE plus metadata signatures."""
    hits = collections.Counter()
    views = [("ascii", data)]
    try:
        views.append(("utf16le", data.decode("utf-16-le", "ignore").encode("utf-8", "ignore")))
    except Exception:
        pass
    for enc, view in views:
        for sev, cat, rx, label in CTX["identity"]:
            if hits[cat] < 3 and rx.search(view):
                hits[cat] += 1
                F.add(sev, cat + "_in_binary", where, "binary contains local identity value %r (%s)" % (label, enc))
        for rx in HOME_RULES:
            for m in rx.finditer(view):
                n = m.group(1).decode("utf-8", "replace").strip()
                if n and n.lower() not in GENERIC_ACCOUNTS and hits["home"] < 3:
                    hits["home"] += 1
                    F.add("HIGH", "home_directory_path_in_binary", where, "binary embeds home path for %r (%s)" % (n, enc))
        for sev, cat, rx in SECRET_RULES:
            if sev == "CRITICAL" and hits[cat] < 1:
                m = rx.search(view)
                if m and b"REDACTED" not in m.group(0):
                    hits[cat] += 1
                    F.add(sev, cat + "_in_binary", where, "binary contains secret material (%s)" % mask(m.group(0)))
    signatures = [
        (b"<x:xmpmeta", "HIGH", "xmp_packet", "XMP metadata packet present"),
        (b"com.apple.quicktime.location.ISO6709", "CRITICAL", "gps_location", "QuickTime GPS location key present"),
        (b"\xa9xyz", "CRITICAL", "gps_location", "QuickTime \\xa9xyz GPS atom present"),
        (b"com.apple.quicktime.creationdate", "HIGH", "media_creation_date", "QuickTime creation date (with local tz offset) present"),
        (b"com.apple.quicktime.make", "MEDIUM", "device_identity", "QuickTime device make/model keys present"),
        (b"com.apple.quicktime.software", "MEDIUM", "device_identity", "QuickTime software version key present"),
        (b"Exif\x00\x00", "HIGH", "exif_block", "embedded EXIF block present"),
        (b"Photoshop 3.0\x00", "HIGH", "iptc_photoshop", "Photoshop/IPTC resource block present"),
    ]
    for sig, sev, cat, det in signatures:
        if sig in data:
            if cat == "exif_block" and ext_of(where) in ("jpg", "jpeg", "jpe", "jfif", "png", "webp", "gif"):
                continue   # handled precisely by the image parsers
            F.add(sev, cat, where, det)


# --------------------------------------------------------------------------- images (stdlib parsers)
EXIF_SENSITIVE = {0x010F: "Make", 0x0110: "Model", 0x0131: "Software", 0x0132: "DateTime", 0x013B: "Artist",
                  0x013C: "HostComputer", 0x8298: "Copyright", 0x9003: "DateTimeOriginal", 0x9004: "DateTimeDigitized",
                  0x9010: "OffsetTime", 0x9011: "OffsetTimeOriginal", 0x9012: "OffsetTimeDigitized",
                  0x927C: "MakerNote", 0x9286: "UserComment", 0xA420: "ImageUniqueID", 0xA430: "CameraOwnerName",
                  0xA431: "BodySerialNumber", 0xA435: "LensSerialNumber", 0x882A: "TimeZoneOffset",
                  0x9290: "SubSecTime", 0x9291: "SubSecTimeOriginal", 0xC62F: "CameraSerialNumber"}


def parse_exif(app1, where):
    t = app1[6:]
    try:
        e = "<" if t[:2] == b"II" else ">"
        def ifd(off):
            n = struct.unpack(e + "H", t[off:off + 2])[0]
            tags = {}
            for i in range(n):
                p = off + 2 + 12 * i
                tag, typ, cnt = struct.unpack(e + "HHI", t[p:p + 8])
                tags[tag] = (typ, cnt, t[p + 8:p + 12])
            nxt = struct.unpack(e + "I", t[off + 2 + 12 * n: off + 6 + 12 * n])[0]
            return tags, nxt
        ifd0, nxt = ifd(struct.unpack(e + "I", t[4:8])[0])
    except (struct.error, IndexError):
        F.add("HIGH", "exif_block", where, "unparseable EXIF block present")
        return
    extra = [k for k in ifd0 if k != 0x0112]
    if not extra and not nxt:
        return   # Orientation-only EXIF is the intended residue
    if 0x8825 in ifd0:
        F.add("CRITICAL", "gps_location", where, "EXIF GPS IFD present (GPSLatitude/Longitude/GPSDateStamp/GPSTimeStamp)")
    names = sorted({EXIF_SENSITIVE.get(k, "0x%04X" % k) for k in extra if k not in (0x8825, 0x8769)})
    if 0x8769 in ifd0:
        try:
            off = struct.unpack(e + "I", ifd0[0x8769][2])[0]
            sub, _ = ifd(off)
            for k in sub:
                if k in EXIF_SENSITIVE:
                    names.append(EXIF_SENSITIVE[k])
            if {0x9010, 0x9011, 0x9012, 0x882A} & set(sub):
                F.add("HIGH", "exif_timezone", where, "EXIF OffsetTime*/TimeZoneOffset tags present (reveals UTC offset)")
        except (struct.error, IndexError, KeyError):
            names.append("ExifIFD")
    if nxt:
        names.append("IFD1-thumbnail")
    F.add("HIGH", "exif_metadata", where, "EXIF tags present: " + ", ".join(sorted(set(names))[:12]))


def audit_jpeg(data, where):
    if not data.startswith(b"\xff\xd8"):
        return
    i, n = 2, len(data)
    while i < n - 1:
        if data[i] != 0xFF:
            return
        while i < n and data[i] == 0xFF:
            i += 1
        if i >= n:
            return
        mk = data[i]
        i += 1
        if mk == 0xD9:
            if n - i > 2:
                F.add("MEDIUM", "jpeg_trailing_data", where, "%d bytes after EOI (MPF images / vendor trailer)" % (n - i))
            return
        if mk == 0x01 or 0xD0 <= mk <= 0xD7:
            continue
        ln = struct.unpack(">H", data[i:i + 2])[0]
        seg = data[i + 2:i + ln]
        i += ln
        if mk == 0xDA:
            j = i
            while True:
                j = data.find(b"\xff", j)
                if j < 0 or j + 1 >= n:
                    return
                nx = data[j + 1]
                if nx == 0x00 or 0xD0 <= nx <= 0xD7 or nx == 0xFF:
                    j += 1 if nx == 0xFF else 2
                    continue
                break
            i = j
            continue
        if mk == 0xE1:
            if seg.startswith(b"Exif\x00\x00"):
                parse_exif(seg, where)
            elif b"ns.adobe.com/xap" in seg[:40] or b"ns.adobe.com/xmp/extension" in seg[:40]:
                F.add("HIGH", "xmp_packet", where, "JPEG XMP packet present")
            else:
                F.add("MEDIUM", "jpeg_app_segment", where, "unknown APP1 segment")
        elif mk == 0xE0:
            if seg.startswith(b"JFIF\x00") and len(seg) >= 14 and (seg[12] or seg[13]):
                F.add("MEDIUM", "embedded_thumbnail", where, "JFIF thumbnail present")
            elif seg.startswith(b"JFXX"):
                F.add("MEDIUM", "embedded_thumbnail", where, "JFXX thumbnail present")
        elif mk == 0xE2:
            if seg.startswith(b"ICC_PROFILE"):
                F.add("LOW", "icc_profile", where, "ICC colour profile present (may carry device/creation date)")
            elif seg.startswith(b"MPF"):
                F.add("MEDIUM", "jpeg_mpf", where, "Multi-Picture Format segment present")
            else:
                F.add("MEDIUM", "jpeg_app_segment", where, "APP2 segment present")
        elif mk == 0xED:
            F.add("HIGH", "iptc_photoshop", where, "APP13 Photoshop/IPTC block present")
        elif mk == 0xFE:
            F.add("MEDIUM", "jpeg_comment", where, "JPEG COM comment: %s" % show(seg, 40))
        elif 0xE3 <= mk <= 0xEF and not (mk == 0xEE and seg.startswith(b"Adobe")):
            F.add("MEDIUM", "jpeg_app_segment", where, "APP%d segment present" % (mk - 0xE0))


PNG_SAFE = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"sBIT", b"bKGD", b"pHYs", b"hIST",
            b"sPLT", b"acTL", b"fcTL", b"fdAT", b"cICP", b"mDCV", b"cLLi"}


def audit_png(data, where):
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return
    i, n = 8, len(data)
    while i + 8 <= n:
        ln = struct.unpack(">I", data[i:i + 4])[0]
        typ = data[i + 4:i + 8]
        body = data[i + 8:i + 8 + ln]
        i += 12 + ln
        if typ in PNG_SAFE:
            if typ == b"IEND":
                if n - i > 0:
                    F.add("MEDIUM", "png_trailing_data", where, "%d bytes after IEND" % (n - i))
                return
            continue
        if typ in (b"tEXt", b"zTXt", b"iTXt"):
            key = body.split(b"\x00", 1)[0]
            sev = "HIGH" if key in (b"XML:com.adobe.xmp", b"Author", b"Creation Time", b"Software", b"Comment", b"Source") else "MEDIUM"
            F.add(sev, "png_text_chunk", where, "PNG %s chunk key=%s" % (typ.decode(), show(key, 30)))
        elif typ == b"eXIf":
            F.add("HIGH", "exif_metadata", where, "PNG eXIf chunk present")
        elif typ == b"tIME":
            F.add("HIGH", "png_timestamp", where, "PNG tIME chunk (last-modification time) present")
        elif typ == b"iCCP":
            F.add("LOW", "icc_profile", where, "PNG iCCP colour profile present")
        elif typ == b"caBX":
            F.add("HIGH", "c2pa_provenance", where, "C2PA/content-credentials chunk present")
        else:
            F.add("LOW", "png_private_chunk", where, "non-standard PNG chunk %s" % show(typ))


def audit_webp(data, where):
    i, n = 12, len(data)
    while i + 8 <= n:
        fourcc = data[i:i + 4]
        ln = struct.unpack("<I", data[i + 4:i + 8])[0]
        i += 8 + ln + (ln & 1)
        if fourcc == b"EXIF":
            F.add("HIGH", "exif_metadata", where, "WebP EXIF chunk present")
        elif fourcc == b"XMP ":
            F.add("HIGH", "xmp_packet", where, "WebP XMP chunk present")
        elif fourcc == b"ICCP":
            F.add("LOW", "icc_profile", where, "WebP ICC profile present")


def audit_gif(data, where):
    if b"\x21\xfe" in data:
        F.add("MEDIUM", "gif_comment", where, "GIF comment extension may be present")
    if b"XMP DataXMP" in data:
        F.add("HIGH", "xmp_packet", where, "GIF XMP application extension present")


# --------------------------------------------------------------------------- PDF
def audit_pdf(data, where):
    linear = b"/Linearized" in data[:2048]
    eofs = data.count(b"%%EOF")
    if eofs > (2 if linear else 1):
        F.add("HIGH", "pdf_incremental_updates", where, "%d revisions (%%EOF x%d): earlier revisions can retain metadata" % (eofs, eofs))
    view = data
    if TOOLS.get("qpdf"):
        with tempfile.TemporaryDirectory(prefix="opsec-audit-pdf-") as td:   # qpdf cannot read stdin
            src = os.path.join(td, "in.pdf")
            with open(src, "wb") as f:
                f.write(data)
            try:
                enc = subprocess.run([TOOLS["qpdf"], "--is-encrypted", src], capture_output=True, timeout=60).returncode == 0
            except Exception:
                enc = False
            if enc:
                F.add("MEDIUM", "pdf_encrypted", where, "encrypted PDF could not be inspected")
            else:
                try:
                    r = subprocess.run([TOOLS["qpdf"], "--qdf", "--object-streams=disable", src, "-"],
                                       capture_output=True, timeout=180)
                    if r.returncode in (0, 3) and r.stdout:
                        view = r.stdout
                    else:
                        F.add("LOW", "pdf_unverified_compressed", where, "qpdf could not decompress this PDF")
                except Exception:
                    F.add("LOW", "pdf_unverified_compressed", where, "qpdf could not decompress this PDF")
    else:
        F.add("LOW", "pdf_unverified_compressed", where, "qpdf not installed: compressed PDF objects not inspected")
    for key in (b"Author", b"Creator", b"Producer", b"Company", b"SourceModified", b"Keywords", b"Subject"):
        for m in re.finditer(rb"/" + key + rb"\s*(\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]*>)", view):
            val = m.group(1)[1:-1].strip()
            if val and val not in (b"Author",) and not re.fullmatch(rb"[0\s]*", val):
                F.add("HIGH", "pdf_info_metadata", where, "/%s = %s" % (key.decode(), show(val, 50)))
                break
    for m in re.finditer(rb"/(CreationDate|ModDate)\s*\(D:(\d{4,14})([+-]\d{2}'?\d{2}'?|Z)?[^)]*\)", view):
        if m.group(2).startswith(b"2000010100"):
            continue
        tz = m.group(3) or b""
        if tz and tz not in (b"Z",) and not tz.startswith((b"+00'00", b"-00'00", b"+0000")):
            F.add("HIGH", "pdf_timezone", where, "/%s carries UTC offset %s" % (m.group(1).decode(), show(tz)))
        else:
            F.add("MEDIUM", "pdf_date", where, "/%s = %s" % (m.group(1).decode(), show(m.group(2))))
    for m in re.finditer(rb"<x:xmpmeta\b.*?</x:xmpmeta>|<rdf:RDF\b.*?</rdf:RDF>", view, re.S):
        if re.search(rb"<rdf:Description\b[^>]*(?:/>|>)[^<]*<|\w+:\w+=\"[^\"]+\"", m.group(0)[20:]):
            F.add("HIGH", "xmp_packet", where, "PDF XMP metadata stream present")
            break
    if re.search(rb"/PieceInfo\b", view):
        F.add("MEDIUM", "pdf_pieceinfo", where, "/PieceInfo application private data present")
    for m in re.finditer(rb"/T\s*\(((?:\\.|[^\\)])*)\)", view):
        head = view[max(0, m.start() - 600):m.start()]
        if b"/Annot" in head and re.search(rb"/Subtype\s*/(?:Text|FreeText|Highlight|Underline|StrikeOut|Squiggly|Ink|Stamp|Square|Circle|Line|Polygon|PolyLine|Caret|Popup)\b", head):
            if m.group(1).strip() not in (b"Author", b""):
                F.add("MEDIUM", "pdf_annotation_author", where, "annotation author /T = %s" % show(m.group(1), 40))
                break
    if b"/EmbeddedFiles" in view:
        F.add("MEDIUM", "pdf_embedded_files", where, "PDF has embedded file attachments (not inspected)")
    for m in re.finditer(rb"stream\r?\n(\xff\xd8.{0,65536})", view, re.S):
        sub = m.group(1)
        if b"Exif\x00\x00" in sub[:65536] or b"ns.adobe.com/xap" in sub[:65536]:
            F.add("HIGH", "pdf_embedded_image_metadata", where, "embedded JPEG carries EXIF/XMP")
            break
    _pdf_textish(view, where)


def _pdf_textish(view, where):
    # Treat the decompressed PDF as a mixed blob: run text rules on printable runs.
    runs = re.findall(rb"[\x09\x0a\x0d\x20-\x7e]{6,}", view)
    blob = b"\n".join(runs)
    if len(blob) > MAX_SCAN:
        blob = blob[:MAX_SCAN]
    scan_content(blob, where + "[pdf-content: regenerate from source to remove]")


# --------------------------------------------------------------------------- Office
def audit_office(data, where, depth):
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError):
        F.add("LOW", "unreadable_container", where, "not a readable OOXML/ODF zip")
        return
    names = z.namelist()
    audit_zip_headers(z, where, office=True)
    for n in names:
        nl = n.lower()
        if any(i.flag_bits & 1 for i in z.infolist()):
            F.add("MEDIUM", "encrypted_container", where, "encrypted office members not inspected")
            return
        try:
            b = z.read(n)
        except Exception:
            continue
        sub = "%s!%s" % (where, n)
        if nl == "docprops/core.xml":
            for tag in (b"dc:creator", b"cp:lastModifiedBy", b"dcterms:created", b"dcterms:modified", b"cp:revision",
                        b"cp:lastPrinted", b"dc:title", b"dc:subject", b"cp:keywords", b"dc:description", b"cp:category"):
                m = re.search(rb"<" + tag + rb"\b[^>]*>([^<]+)</" + tag + rb">", b)
                if m and m.group(1).strip() not in (b"Author", b"2000-01-01T00:00:00Z"):
                    sev = "HIGH" if tag in (b"dc:creator", b"cp:lastModifiedBy", b"dcterms:created", b"dcterms:modified", b"cp:lastPrinted") else "MEDIUM"
                    F.add(sev, "office_core_properties", where, "%s = %s" % (tag.decode(), show(m.group(1), 40)))
        elif nl == "docprops/app.xml":
            for tag in (b"Company", b"Manager", b"TotalTime", b"Template", b"HyperlinkBase", b"AppVersion", b"Application"):
                m = re.search(rb"<" + tag + rb">([^<]+)</" + tag + rb">", b)
                if m and m.group(1).strip():
                    sev = "HIGH" if tag in (b"Company", b"Manager") else ("MEDIUM" if tag in (b"TotalTime", b"Template", b"HyperlinkBase") else "LOW")
                    F.add(sev, "office_app_properties", where, "%s = %s" % (tag.decode(), show(m.group(1), 40)))
        elif nl == "docprops/custom.xml":
            sev = "HIGH" if b"MSIP_Label" in b else "MEDIUM"
            F.add(sev, "office_custom_properties", where, "custom properties part present%s" % (" (Microsoft Purview sensitivity label: tenant/site GUIDs, timestamps)" if sev == "HIGH" else ""))
        elif nl.startswith("docprops/thumbnail") or nl.startswith("thumbnails/"):
            F.add("LOW", "office_thumbnail", where, "embedded document thumbnail present")
        elif nl == "meta.xml":
            for tag in (b"meta:initial-creator", b"dc:creator", b"meta:creation-date", b"dc:date", b"meta:editing-duration", b"meta:editing-cycles", b"meta:generator", b"meta:printed-by"):
                m = re.search(rb"<" + tag + rb"\b[^>]*>([^<]+)</" + tag + rb">", b)
                if m and m.group(1).strip() not in (b"Author", b"2000-01-01T00:00:00Z"):
                    F.add("HIGH" if tag != b"meta:generator" else "LOW", "odf_meta", where, "%s = %s" % (tag.decode(), show(m.group(1), 40)))
        if nl.endswith((".xml", ".rels", ".vml")):
            if re.search(rb"\s(?:w|w14|w15)?:?rsid[A-Za-z]*=\"[0-9A-Fa-f]+\"", b) or b"<w:rsids>" in b:
                F.add("MEDIUM", "office_rsid", where, "Word revision-session IDs (rsid) present: link edits across documents")
            if b"attachedTemplate" in b:
                F.add("HIGH", "office_template_path", where, "w:attachedTemplate reference present (often C:\\Users\\<name>\\...\\Normal.dotm)")
            if b"absPath" in b:
                F.add("HIGH", "office_abs_path", where, "x15ac:absPath (absolute save path) present")
            if b"revisionPtr" in b:
                F.add("MEDIUM", "office_revision_ptr", where, "xr:revisionPtr document GUIDs present")
            for m in re.finditer(rb"\s(?:\w+:)?author=\"([^\"]*)\"", b):
                if m.group(1) not in (b"Author", b""):
                    F.add("HIGH", "office_comment_author", where, "author attribute = %s (%s)" % (show(m.group(1), 30), n))
                    break
            for m in re.finditer(rb"\s(?:\w+:)?(?:userId|providerId)=\"([^\"]+)\"", b):
                if m.group(1) not in (b"None", b"Author"):
                    F.add("HIGH", "office_account_id", where, "userId/providerId = %s (%s)" % (show(m.group(1), 40), n))
                    break
            for m in re.finditer(rb"\s(?:\w+:)?(?:date|dateUtc|dT|dt|created)=\"(\d{4}-\d{2}-\d{2}T[^\"]*)\"", b):
                if not m.group(1).startswith(b"2000-01-01T00:00:00"):
                    F.add("MEDIUM", "office_revision_timestamp", where, "tracked-change/comment timestamp %s (%s)" % (show(m.group(1)), n))
                    break
            for m in re.finditer(rb"<(?:\w+:)?author>([^<]+)</(?:\w+:)?author>|<dc:creator>([^<]+)</dc:creator>", b):
                v = m.group(1) or m.group(2)
                if v.strip() != b"Author":
                    F.add("HIGH", "office_comment_author", where, "author element = %s (%s)" % (show(v, 30), n))
                    break
            if PERSON_RE.search(nl):
                for m in re.finditer(rb"\s(?:name|displayName)=\"([^\"]+)\"", b):
                    if m.group(1) != b"Author":
                        F.add("HIGH", "office_person", where, "person/comment author = %s (%s)" % (show(m.group(1), 30), n))
                        break
            if b"PrinterName" in b or b"PrinterSetup" in b:
                F.add("MEDIUM", "odf_printer", where, "printer name/driver settings present")
            scan_content(b, sub)
        elif nl.endswith(".bin") and "embeddings" in nl:
            F.add("MEDIUM", "office_ole_embedding", where, "embedded OLE object (%s) not inspected" % n)
        else:
            analyze_bytes(b, n, sub, depth + 1)


PERSON_RE = re.compile(r"(?:commentauthors|authors|people|person\d*)\.xml$")


# --------------------------------------------------------------------------- archives
def audit_zip_headers(z, where, office=False):
    bad_dt, extras, junk = 0, 0, []
    for i in z.infolist():
        if i.date_time not in ZIP_OK_DT:
            bad_dt += 1
        ex, p = i.extra, 0
        while p + 4 <= len(ex):
            hid, ln = struct.unpack("<HH", ex[p:p + 4])
            if hid in (0x5455, 0x7875, 0x000D, 0x5855):
                extras += 1
                break
            p += 4 + ln
        base = i.filename.rstrip("/").rsplit("/", 1)[-1]
        if i.filename.startswith("__MACOSX/") or base.startswith("._") or base in JUNK_FILES or base in JUNK_DIRS:
            junk.append(i.filename)
    if bad_dt:
        F.add("MEDIUM", "archive_timestamps", where, "%d zip member(s) carry real modification times" % bad_dt)
    if extras:
        F.add("MEDIUM", "archive_extra_fields", where, "%d zip member(s) carry UT/ux extra fields (atime/ctime/uid/gid)" % extras)
    for j in junk[:5]:
        F.add("HIGH", "archive_breadcrumb_member", where, "breadcrumb member %s" % j)
    if z.comment:
        F.add("LOW", "archive_comment", where, "zip comment: %s" % show(z.comment, 40))


def audit_zip(data, where, depth):
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError):
        F.add("LOW", "unreadable_container", where, "unreadable zip")
        return
    audit_zip_headers(z, where)
    if sum(i.file_size for i in z.infolist()) > 4 * MAX_SCAN:
        F.add("LOW", "container_too_large", where, "zip too large to inspect members")
        return
    for i in z.infolist():
        if i.is_dir():
            continue
        if i.flag_bits & 1:
            F.add("MEDIUM", "encrypted_container", where, "encrypted zip members not inspected")
            return
        mode = (i.external_attr >> 16) & 0xFFFF
        if stat.S_ISLNK(mode):
            F.add("MEDIUM", "archive_symlink", where, "symlink member %s" % i.filename)
            continue
        try:
            analyze_bytes(z.read(i), i.filename, "%s!%s" % (where, i.filename), depth + 1)
        except Exception as e:
            F.add("LOW", "unreadable_member", where, "%s: %s" % (i.filename, e))


def audit_tar(data, where, depth, comp):
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:" + comp)
        members = tf.getmembers()
    except (tarfile.TarError, OSError, EOFError):
        F.add("LOW", "unreadable_container", where, "unreadable tar")
        return
    bad_t, owners, pax = 0, set(), set()
    for m in members:
        if m.mtime not in (EPOCH, 0):
            bad_t += 1
        if m.uname or m.gname:
            owners.add("%s:%s" % (m.uname, m.gname))
        if m.uid not in (0,) or m.gid not in (0,):
            owners.add("uid=%d gid=%d" % (m.uid, m.gid))
        for k in (m.pax_headers or {}):
            if k in ("atime", "ctime") or k.startswith(("LIBARCHIVE.xattr", "SCHILY.xattr", "SCHILY.acl", "SCHILY.fflags")):
                pax.add(k)
        base = m.name.rstrip("/").rsplit("/", 1)[-1]
        if base.startswith("._") or base in JUNK_FILES or base in JUNK_DIRS:
            F.add("HIGH", "archive_breadcrumb_member", where, "breadcrumb member %s" % m.name)
    if bad_t:
        F.add("MEDIUM", "archive_timestamps", where, "%d tar member(s) carry real mtimes" % bad_t)
    for o in sorted(owners)[:3]:
        F.add("HIGH" if not o.startswith("uid=") else "MEDIUM", "archive_owner", where, "tar owner info %s" % o)
    for k in sorted(pax)[:5]:
        F.add("MEDIUM", "archive_pax_header", where, "PAX header %s (xattrs/atime/ctime)" % k)
    if sum(m.size for m in members) > 4 * MAX_SCAN:
        return
    for m in members:
        if m.isfile():
            try:
                analyze_bytes(tf.extractfile(m).read(), m.name, "%s!%s" % (where, m.name), depth + 1)
            except Exception:
                pass


def audit_gzip_header(data, where):
    if data[:2] != b"\x1f\x8b" or len(data) < 10:
        return
    flg = data[3]
    mtime = struct.unpack("<I", data[4:8])[0]
    if mtime not in (0, EPOCH):
        F.add("MEDIUM", "gzip_header_mtime", where, "gzip header MTIME=%s" % datetime.datetime.utcfromtimestamp(mtime).strftime("%Y-%m-%dT%H:%M:%SZ"))
    if flg & 0x08:
        nm = data[10:data.find(b"\x00", 10)] if not flg & 0x04 else b"?"
        F.add("MEDIUM", "gzip_header_filename", where, "gzip header stores original filename %s" % show(nm, 40))
    if flg & 0x10:
        F.add("LOW", "gzip_header_comment", where, "gzip header comment present")


# --------------------------------------------------------------------------- dispatcher
def analyze_bytes(data, name, where, depth=0):
    if depth > MAX_NEST:
        return
    ext = ext_of(name)
    if ext in OOXML or ext in ODF or ext == "epub":
        audit_office(data, where, depth)
    elif ext in PACKAGES:
        F.add("LOW", "application_package_unverified", where, "application package not inspected (signed container)")
    elif ext == "zip" or (data[:4] == b"PK\x03\x04" and ext not in OOXML):
        audit_zip(data, where, depth)
    elif ext in ("tar", "tgz", "tar.gz", "tbz2", "tar.bz2", "txz", "tar.xz"):
        if ext in ("tgz", "tar.gz"):
            audit_gzip_header(data, where)
        audit_tar(data, where, depth, {"tar": "", "tgz": "gz", "tar.gz": "gz", "tbz2": "bz2", "tar.bz2": "bz2", "txz": "xz", "tar.xz": "xz"}[ext])
    elif ext == "gz" or data[:2] == b"\x1f\x8b":
        audit_gzip_header(data, where)
        try:
            inner = gzip.decompress(data)[:MAX_SCAN]
            analyze_bytes(inner, name[:-3] if name.endswith(".gz") else name + ".out", where + "!payload", depth + 1)
        except Exception:
            pass
    elif ext == "pdf" or data[:5] == b"%PDF-":
        audit_pdf(data, where)
    elif data.startswith(b"\xff\xd8"):
        audit_jpeg(data, where)
    elif data.startswith(b"\x89PNG"):
        audit_png(data, where)
    elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        audit_webp(data, where)
    elif data[:4] == b"GIF8":
        audit_gif(data, where)
    elif ext in UNSCANNABLE:
        F.add("LOW", "opaque_container", where, ".%s container not inspected; review manually" % ext)
        scan_binary(data, where)
    elif ext in OPAQUE:
        scan_binary(data, where)
        if not TOOLS.get("exiftool"):
            F.add("LOW", "media_unverified", where, "exiftool not installed: %s metadata only signature-scanned" % ext)
    else:
        if ext == "svg":
            if re.search(rb"<metadata\b", data, re.I):
                F.add("MEDIUM", "svg_metadata", where, "<metadata> block present")
            if re.search(rb"inkscape:export-filename|sodipodi:docname|inkscape:window-", data):
                F.add("MEDIUM", "svg_editor_state", where, "Inkscape export path/docname/window geometry present")
            if re.search(rb"<!--\s*Generator:", data):
                F.add("LOW", "svg_generator", where, "generator comment present")
        if ext == "ipynb" and re.search(rb'"(?:execution|ExecuteTime|papermill)"\s*:', data):
            F.add("MEDIUM", "notebook_execution_metadata", where, "notebook execution timestamps/papermill metadata present")
        scan_content(data[:MAX_SCAN], where)


# --------------------------------------------------------------------------- filesystem pass
FILENAME_TIME_RE = re.compile(r"(?:19|20)\d{2}[-_.]?[01]\d[-_.]?[0-3]\d(?:[ _T-]|\s+at\s+)[0-2]?\d[.:_-]?[0-5]\d(?:[.:_-]?[0-5]\d)?")
FILENAME_DEVICE_RE = re.compile(r"^(?:IMG_\d{4,}|IMG_\d{8}_\d{6}|PXL_\d{8}_\d+|DSC[_F]?\d{4,}|VID_\d{8}|Screenshot|Screen Shot|Screen Recording|WhatsApp (?:Image|Video)|Signal-\d{4}|photo_\d{4})", re.I)


def fs_pass(root, a):
    root_real = os.path.realpath(root)
    stats, files = {}, []
    bad_mtime, bad_atime, bad_birth = [], [], []
    root_st = os.lstat(root)            # before os.walk lists (and touches) it
    for dp, dns, fns in os.walk(root, topdown=True):
        rel_dp = os.path.relpath(dp, root)
        in_git = rel_dp == ".git" or rel_dp.startswith(".git" + os.sep)
        keep = []
        for d in sorted(dns):
            p = os.path.join(dp, d)
            rel = os.path.relpath(p, root)
            if d == ".git" and dp == root:
                keep.append(d)
                continue
            if in_git:
                keep.append(d)
                continue
            if d in JUNK_DIRS:
                F.add("HIGH", "breadcrumb_directory", rel, "OS/editor/cache directory %s" % d)
            elif d in VCS_OTHER or d == ".git":
                F.add("HIGH", "vcs_metadata", rel, "version-control metadata directory %s" % d)
            elif d in CRED_DIRS:
                F.add("CRITICAL", "credential_directory", rel, "credential store directory %s" % d)
            elif os.path.isfile(os.path.join(p, "pyvenv.cfg")):
                F.add("HIGH", "virtualenv", rel, "Python virtualenv (pyvenv.cfg has absolute home path; shebangs too)")
            keep.append(d)
        dns[:] = keep
        for name in [""] + dns + fns:
            p = os.path.join(dp, name) if name else dp
            if name == "" and dp != root:
                continue
            try:
                st_ = root_st if p == root else os.lstat(p)
            except OSError:
                continue
            rel = os.path.relpath(p, root)
            stats[p] = st_
            if int(st_.st_mtime) != EPOCH:
                bad_mtime.append(rel)
            if int(st_.st_atime) != EPOCH and not stat.S_ISLNK(st_.st_mode):
                bad_atime.append(rel)
            bt = getattr(st_, "st_birthtime", None)
            if bt is not None and int(bt) != EPOCH:
                bad_birth.append(rel)
            if in_git or (name == ".git" and dp == root):
                continue
            if stat.S_ISLNK(st_.st_mode):
                tgt = os.readlink(p)
                res = os.path.realpath(os.path.join(os.path.dirname(p), tgt))
                if os.path.isabs(tgt) or not (res == root_real or res.startswith(root_real + os.sep)):
                    F.add("HIGH", "symlink_escape", rel, "symlink -> %s (absolute or outside tree; leaks host paths)" % show(tgt, 60))
            elif stat.S_ISFIFO(st_.st_mode) or stat.S_ISSOCK(st_.st_mode) or stat.S_ISBLK(st_.st_mode) or stat.S_ISCHR(st_.st_mode):
                F.add("MEDIUM", "special_file", rel, "fifo/socket/device node")
            elif stat.S_ISREG(st_.st_mode) and name in fns:
                files.append(p)
                if st_.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    F.add("LOW", "setuid_bit", rel, "setuid/setgid bit set")
            if name and not in_git:
                check_name(name, rel, p, st_)
    if bad_mtime:
        F.add("HIGH", "fs_mtime_not_normalized", ", ".join(bad_mtime[:a.max_examples]), "%d path(s) have mtime != 2000-01-01T00:00:00Z (re-run purge.sh --rescrub after manual edits)" % len(bad_mtime))
    if bad_atime:
        F.add("MEDIUM", "fs_atime_not_normalized", ", ".join(bad_atime[:a.max_examples]), "%d path(s) have atime != epoch (only matters if copied with cp -p/rsync -U)" % len(bad_atime))
    if bad_birth:
        F.add("MEDIUM", "fs_birthtime_not_normalized", ", ".join(bad_birth[:a.max_examples]), "%d path(s) have birth time != epoch (macOS)" % len(bad_birth))
    return stats, files


def check_name(name, rel, path, st_):
    if name in JUNK_FILES or JUNK_RE.match(name):
        F.add("HIGH", "breadcrumb_file", rel, "OS/editor/cache artifact %s" % show(name, 40))
    if name.startswith("._"):
        try:
            with open(path, "rb") as f:
                if f.read(4) == b"\x00\x05\x16\x07":
                    F.add("HIGH", "appledouble", rel, "AppleDouble resource fork")
        except OSError:
            pass
    if name == "settings.local.json" and rel.replace(os.sep, "/").endswith(".claude/settings.local.json"):
        F.add("HIGH", "breadcrumb_file", rel, "Claude Code local settings")
    if name == ".gitmodules":
        F.add("MEDIUM", "vcs_metadata", rel, ".gitmodules (submodule URLs)")
    if name not in CRED_KEEP and (name in CRED_FILES or CRED_RE.match(name)):
        F.add("CRITICAL", "credential_file", rel, "credential/secret store file %s" % name)
    if name.endswith((".pem", ".key")):
        try:
            with open(path, "rb") as f:
                head = f.read(8192)
                if re.search(rb"PRIVATE KEY(?: BLOCK)?-----\s*(?!REDACTED)[A-Za-z0-9+/=]{16,}", head):
                    F.add("CRITICAL", "private_key_file", rel, "file contains a PRIVATE KEY block header")
        except OSError:
            pass
    nb = name.encode("utf-8", "surrogateescape")
    for sev, cat, rx, label in CTX["identity"]:
        if rx.search(nb):
            F.add("HIGH", "identity_in_filename", rel, "file/dir name contains identity value %r" % label)
    if FILENAME_DEVICE_RE.match(name):
        F.add("MEDIUM", "device_style_filename", rel, "camera/screenshot-style name reveals device and capture time")
    elif FILENAME_TIME_RE.search(name):
        F.add("LOW", "timestamp_in_filename", rel, "file name embeds a date-time")


def xattr_pass(root, stats):
    found = collections.Counter()
    if hasattr(os, "listxattr"):
        for p in stats:
            try:
                for at in os.listxattr(p, follow_symlinks=False):
                    if at.startswith("security.selinux"):
                        continue
                    found[at] += 1
            except OSError:
                pass
    elif sys.platform == "darwin" and shutil.which("xattr"):
        out = sh(["xattr", "-rl", root])
        for line in out.splitlines():
            m = re.match(r"^.+?: (com\.apple\.[\w.:-]+|[\w.:-]+):", line)
            if m:
                found[m.group(1)] += 1
    for at, n in found.most_common():
        sev = "HIGH" if ("quarantine" in at or "metadata" in at or "wherefroms" in at.lower() or at.startswith("user.")) else "MEDIUM"
        F.add(sev, "extended_attribute", root, "%s on %d path(s)" % (at, n))


# --------------------------------------------------------------------------- exiftool
EXIF_HIGH_NAMES = re.compile(r"(?i)^(?:OffsetTime\w*|TimeZone\w*|CreateDate|ModifyDate|DateTimeOriginal|DateTimeDigitized|DateTime|"
                             r"MetadataDate|DateCreated|DigitalCreationDate\w*|TimeCreated|CreationDate\w*|ContentCreateDate|"
                             r"MediaCreateDate|MediaModifyDate|TrackCreateDate|TrackModifyDate|Author|Creator|Artist|Owner\w*|"
                             r"Copyright\w*|Rights|Make|Model|\w*SerialNumber|HostComputer|Software|CreatorTool|Producer|"
                             r"LastModifiedBy|Company|Manager|UserComment|ImageUniqueID|DocumentID|InstanceID|"
                             r"OriginalDocumentID|History\w*|DerivedFrom\w*|Location\w*|City|Country\w*|State|Province-State|"
                             r"Sub-location|ContentIdentifier|MediaGroupUUID|RunTimeSinceEpoch|MakerNote\w*|ThumbnailImage|"
                             r"PreviewImage|PhotoshopThumbnail|LensModel|LensMake|Encoder|EncodedBy|Comment|Title|Description|"
                             r"Keywords|Subject|XPAuthor|XPComment|XPKeywords|XPSubject|XPTitle)$")
EXIF_SKIP_GROUPS = {"ExifTool", "System", "File", "Composite"}


def exiftool_pass(root):
    ex = TOOLS.get("exiftool")
    if not ex:
        return
    args = [ex, "-j", "-G1", "-a", "-u", "-s", "-q", "-q", "-r", "-i", ".git", "-api", "LargeFileSupport=1"]
    for e in EXIF_EXT:
        args += ["-ext", e]
    try:
        r = subprocess.run(args + [root], capture_output=True, timeout=1800)
        data = json.loads(r.stdout.decode("utf-8", "replace") or "[]")
    except Exception as e:
        F.add("LOW", "exiftool_error", root, "exiftool sweep failed: %s" % e)
        return
    for rec in data:
        src = rec.get("SourceFile", "?")
        rel = os.path.relpath(src, root) if os.path.isabs(src) else src
        for key, val in rec.items():
            if ":" not in key:
                continue
            grp, name = key.split(":", 1)
            if grp in EXIF_SKIP_GROUPS:
                continue
            sval = str(val)
            if re.match(r"^(?:2000:01:01 00:00:00|0000:00:00 00:00:00|1904:01:01 00:00:00|1970:01:01 00:00:00)", sval) or sval.strip() in ("", "Author", "None"):
                continue
            if grp.startswith("ICC") or grp in ("JFIF", "PNG", "PNG-pHYs", "RIFF", "GIF", "PDF") and name in (
                    "PDFVersion", "Linearized", "PageCount", "ImageWidth", "ImageHeight", "BitDepth", "ColorType",
                    "Compression", "Filter", "Interlace", "PixelsPerUnitX", "PixelsPerUnitY", "PixelUnits", "Encryption"):
                continue
            if "GPS" in name or name in ("GPSPosition", "LocationInformation") or "ISO6709" in name or name == "GPSCoordinates":
                F.add("CRITICAL", "gps_location", rel, "%s present" % key)
            elif re.search(r"(?i)OffsetTime|TimeZone", name):
                F.add("HIGH", "embedded_timezone", rel, "%s = %s" % (key, show(sval, 30)))
            elif EXIF_HIGH_NAMES.match(name):
                sev = "MEDIUM" if grp in ("QuickTime", "Track1", "Track2", "Track3", "Track4") and name in ("Encoder", "Comment") else "HIGH"
                F.add(sev, "embedded_metadata", rel, "%s = %s" % (key, show(sval, 40)))
            elif grp.startswith(("XMP", "IPTC", "Photoshop", "MakerNotes", "Apple", "Canon", "Nikon", "Sony", "FujiFilm", "Samsung", "Google")):
                F.add("MEDIUM", "embedded_metadata", rel, "%s present" % key)


# --------------------------------------------------------------------------- git
def git_pass(root, a):
    gd = os.path.join(root, ".git")
    if not os.path.lexists(gd):
        return
    if not os.path.isdir(gd):
        F.add("HIGH", "git_gitlink", ".git", ".git is a gitlink file (gitdir: points at a host path)")
        return
    git = TOOLS.get("git")
    F.add("INFO", "git_present", ".git", "repository present: history was audited (strip it unless history is required)")
    for sub, sev, det in (("logs", "HIGH", "reflogs present (identities + local timezones of every ref update)"),
                          ("refs/original", "HIGH", "refs/original backup of pre-rewrite history present"),
                          ("refs/stash", "HIGH", "stash ref present"), ("refs/remotes", "MEDIUM", "remote-tracking refs present"),
                          ("filter-repo", "HIGH", "filter-repo commit-map (old->new hashes) present"),
                          ("FETCH_HEAD", "MEDIUM", "FETCH_HEAD present (remote URL)"), ("COMMIT_EDITMSG", "LOW", "COMMIT_EDITMSG present")):
        if os.path.exists(os.path.join(gd, sub)):
            F.add(sev, "git_metadata", ".git/" + sub, det)
    hooks = os.path.join(gd, "hooks")
    if os.path.isdir(hooks) and any(not f.endswith(".sample") for f in os.listdir(hooks)):
        F.add("MEDIUM", "git_metadata", ".git/hooks", "custom hooks present (may embed host paths)")
    try:
        with open(os.path.join(gd, "config"), "rb") as f:
            cfg = f.read()
        if re.search(rb"(?m)^\s*\[remote ", cfg):
            F.add("HIGH", "git_config", ".git/config", "remote(s) configured (URLs reveal hosts/usernames)")
        if re.search(rb"(?m)^\s*\[user\]", cfg):
            F.add("HIGH", "git_config", ".git/config", "[user] identity in repo config")
        if re.search(rb"(?mi)^\s*(?:\[credential|\[includeIf|\[http |\s*sshCommand|\s*worktree\s*=)", cfg):
            F.add("MEDIUM", "git_config", ".git/config", "credential/includeIf/http/sshCommand/worktree settings present")
        scan_content(cfg, ".git/config")
    except OSError:
        pass
    idx = os.path.join(gd, "index")
    if os.path.exists(idx):
        try:
            with open(idx, "rb") as f:
                data = f.read()
            if data[:4] == b"DIRC" and struct.unpack(">I", data[8:12])[0] > 0:
                ctime, _, mtime, _, dev, ino, _, uid, gid = struct.unpack(">IIIIIIIII", data[12:48])
                if any((ctime, mtime, dev, ino, uid, gid)):
                    F.add("MEDIUM", "git_index_stat", ".git/index", "index stores stat data (mtimes, inode, uid/gid) of the packer's machine")
        except (OSError, struct.error):
            pass
    if not git:
        F.add("MEDIUM", "git_unverified", ".git", "git not installed: history not inspected")
        return
    env = dict(os.environ, GIT_DIR=gd, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    try:
        allobj = subprocess.run([git, "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)"],
                                env=env, capture_output=True, timeout=600).stdout.split()
        reach = set(subprocess.run([git, "rev-list", "--all", "--objects", "--no-object-names"], env=env,
                                   capture_output=True, timeout=600).stdout.split())
    except Exception as e:
        F.add("MEDIUM", "git_unverified", ".git", "could not enumerate objects: %s" % e)
        return
    shas = allobj[0::2]
    unreach = [s for s in shas if s not in reach]
    if unreach:
        F.add("HIGH", "git_unreachable_objects", ".git", "%d unreachable object(s) still stored (pre-rewrite data recoverable)" % len(unreach))
    tzs, dates, idents, sigs = collections.Counter(), collections.Counter(), collections.Counter(), 0
    p = subprocess.Popen([git, "cat-file", "--batch-all-objects", "--batch", "--unordered"], env=env, stdout=subprocess.PIPE)
    rd = p.stdout
    try:
        while True:
            hdr = rd.readline()
            if not hdr:
                break
            parts = hdr.split()
            if len(parts) < 3:
                break
            sha, typ, size = parts[0].decode(), parts[1], int(parts[2])
            body = rd.read(size)
            rd.read(1)
            where = "git:%s:%s" % (typ.decode(), sha[:12])
            if typ in (b"commit", b"tag"):
                head, _, msg = body.partition(b"\n\n")
                for line in head.split(b"\n"):
                    m = re.match(rb"^(author|committer|tagger) (.*) <([^>]*)> (\d+) ([+-]\d{4})$", line)
                    if m:
                        idents[(m.group(2), m.group(3))] += 1
                        tzs[m.group(5)] += 1
                        dates[int(m.group(4))] += 1
                    if line.startswith(b"gpgsig") or line.startswith(b"gpgsig-sha256"):
                        sigs += 1
                if b"-----BEGIN PGP SIGNATURE-----" in msg or b"-----BEGIN SSH SIGNATURE-----" in msg:
                    sigs += 1
                if not a.no_git_history:
                    scan_content(msg, where + ":message", per_cat_cap=2)
            elif typ == b"tree" and not a.no_git_history:
                for nm in re.findall(rb"\d+ ([^\x00]+)\x00", body):
                    n = nm.decode("utf-8", "replace")
                    if n in JUNK_FILES or n in JUNK_DIRS or JUNK_RE.match(n) or n.startswith("._") or n in VCS_OTHER:
                        F.add("HIGH", "breadcrumb_in_git_history", where, "history contains breadcrumb path %s" % show(n, 40))
                    elif n in CRED_DIRS or (n not in CRED_KEEP and (n in CRED_FILES or CRED_RE.match(n))):
                        F.add("CRITICAL", "credential_in_git_history", where, "history contains credential path %s" % show(n, 40))
                    for sev, cat, rx, label in CTX["identity"]:
                        if rx.search(nm):
                            F.add("HIGH", "identity_in_git_filename", where, "tree entry %s contains %r" % (show(nm, 40), label))
            elif typ == b"blob" and not a.no_git_history and size <= MAX_SCAN:
                analyze_bytes(body, "blob", where, 1)
    finally:
        p.stdout.close()
        p.wait()
    for tz, n in tzs.items():
        if tz not in (b"+0000", b"-0000"):
            F.add("HIGH", "git_timezone", ".git", "%d author/committer/tagger line(s) with offset %s" % (n, tz.decode()))
    non_epoch = sum(n for d, n in dates.items() if d != EPOCH)
    if non_epoch:
        F.add("HIGH", "git_activity_times", ".git", "%d identity line(s) carry real timestamps (activity pattern / working hours)" % non_epoch)
    for (nm, em), n in idents.items():
        e = em.lower()
        if not (e.endswith(b".invalid") or e.endswith(b"@example.com") or e == b""):
            F.add("HIGH", "git_identity", ".git", "identity %s <%s> on %d line(s)" % (show(nm, 30), show(em, 40), n))
    if sigs:
        F.add("HIGH", "git_signatures", ".git", "%d signed object(s): signature key IDs identify the signer" % sigs)
    if TOOLS.get("gitleaks"):
        run_gitleaks(["git", root], "git history")


# --------------------------------------------------------------------------- gitleaks
def run_gitleaks(args, label):
    gl = TOOLS["gitleaks"]
    with tempfile.TemporaryDirectory(prefix="opsec-audit-") as td:
        rep = os.path.join(td, "r.json")
        if args[0] == "dir" and subprocess.run([gl, "dir", "--help"], capture_output=True).returncode != 0:
            cmd = [gl, "detect", "--no-git", "--source", args[1]]
        elif args[0] == "git" and subprocess.run([gl, "git", "--help"], capture_output=True).returncode != 0:
            cmd = [gl, "detect", "--source", args[1]]
        else:
            cmd = [gl] + args
        subprocess.run(cmd + ["--no-banner", "--redact", "--exit-code", "0", "--report-format", "json", "--report-path", rep],
                       capture_output=True, timeout=1800)
        try:
            with open(rep) as f:
                res = json.load(f) or []
        except (OSError, ValueError):
            res = []
        for r in res:
            if "REDACTED" in (r.get("Match") or "") and "REDACTED_" in (r.get("Match") or ""):
                continue
            F.add("CRITICAL", "gitleaks_" + (r.get("RuleID") or "finding"), "%s:%s" % (r.get("File") or r.get("Commit", "")[:12], r.get("StartLine", "?")),
                  "gitleaks finding in %s" % label)


# --------------------------------------------------------------------------- main
def main():
    global F
    ap = argparse.ArgumentParser(description="opsec-purge forensic audit")
    ap.add_argument("root")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], default="high")
    ap.add_argument("--json")
    ap.add_argument("--redact-term", action="append")
    ap.add_argument("--redact-file", action="append")
    ap.add_argument("--internal-domain", action="append")
    ap.add_argument("--allow-email-domain", action="append")
    ap.add_argument("--no-git-history", action="store_true")
    ap.add_argument("--max-examples", type=int, default=5)
    a = ap.parse_args()
    root = os.path.abspath(a.root)
    if not os.path.isdir(root):
        print("error: not a directory: %s" % root, file=sys.stderr)
        return 2
    F = Findings(a.max_examples)
    for t in ("exiftool", "qpdf", "git", "gitleaks"):
        TOOLS[t] = shutil.which(t)
    ident = discover_identity(a)
    CTX["identity"] = build_identity_patterns(ident)
    CTX["email_allow"] = set(EMAIL_ALLOW) | {d.lower() for d in (a.allow_email_domain or [])}

    stats, files = fs_pass(root, a)              # stat BEFORE reading anything
    xattr_pass(root, stats)
    for p in files:
        rel = os.path.relpath(p, root)
        try:
            if os.path.getsize(p) > 4 * MAX_SCAN and ext_of(p) not in ("zip", "pdf"):
                F.add("LOW", "file_too_large", rel, "larger than scan limit; not inspected")
                continue
            fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOATIME", 0))
            with os.fdopen(fd, "rb") as f:
                data = f.read()
        except PermissionError:
            with open(p, "rb") as f:
                data = f.read()
        except OSError as e:
            F.add("LOW", "unreadable_file", rel, str(e))
            continue
        try:
            analyze_bytes(data, os.path.basename(p), rel, 0)
        except Exception as e:
            F.add("LOW", "analyzer_error", rel, "%s: %s" % (type(e).__name__, e))
    exiftool_pass(root)
    git_pass(root, a)
    if TOOLS.get("gitleaks"):
        run_gitleaks(["dir", root], "working tree")
    # restore access times the audit itself disturbed
    for p, st_ in stats.items():
        try:
            now = os.lstat(p)
            if int(now.st_atime) != int(st_.st_atime) and int(now.st_mtime) == int(st_.st_mtime):
                os.utime(p, ns=(st_.st_atime_ns, now.st_mtime_ns), follow_symlinks=False)
        except (OSError, NotImplementedError):
            pass

    threshold = RANK[a.fail_on.upper()]
    worst = F.worst()
    passed = worst > threshold
    groups = F.by_sev()
    counts = {s: sum(e["count"] for e in groups.get(s, [])) for s in SEVS}
    print("=" * 78)
    print(" opsec-purge forensic audit v%s" % VERSION)
    print(" target   : %s" % root)
    print(" time     : %s" % datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    print(" tools    : %s" % ", ".join("%s=%s" % (k, "yes" if v else "NO") for k, v in TOOLS.items()))
    print(" identity : %d local identity pattern(s) checked (values not printed)" % len(CTX["identity"]))
    print(" files    : %d regular file(s) scanned" % len(files))
    print(" fail-on  : %s and above" % a.fail_on.upper())
    print("=" * 78)
    for s in SEVS:
        es = sorted(groups.get(s, []), key=lambda e: (e["category"], e["detail"]))
        if not es:
            continue
        print("\n[%s] %d finding(s)" % (s, counts[s]))
        for e in es:
            print("  - %-34s %s%s" % (e["category"], e["detail"], (" (x%d)" % e["count"]) if e["count"] > 1 else ""))
            for ex in e["examples"]:
                print("      at %s" % ex)
    if not any(groups.values()):
        print("\nNo findings.")
    print("\n" + "-" * 78)
    print(" CRITICAL=%d HIGH=%d MEDIUM=%d LOW=%d INFO=%d" % tuple(counts[s] for s in SEVS))
    print(" RESULT: %s" % ("PASS" if passed else "FAIL"))
    if not TOOLS.get("exiftool"):
        print(" NOTE: exiftool missing -> HEIC/TIFF/RAW/video metadata only signature-checked.")
    if not TOOLS.get("qpdf"):
        print(" NOTE: qpdf missing -> compressed PDF objects not inspected.")
    print(" NOTE: a PASS covers machine-detectable metadata only. Visible content (faces, screens,")
    print("       documents in photos, writing style, project semantics) still needs human review.")
    print("-" * 78)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump({"version": VERSION, "target": root, "result": "PASS" if passed else "FAIL", "fail_on": a.fail_on,
                       "counts": counts, "tools": {k: bool(v) for k, v in TOOLS.items()},
                       "findings": list(F.items.values())}, f, indent=2)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
