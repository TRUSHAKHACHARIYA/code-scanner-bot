#!/usr/bin/env python3
"""Code Scanner Bot - malware heuristics + report aggregator.

Subcommands:
  heuristics  Scan files for malware / backdoor / supply-chain patterns.
  report      Merge results from all scanners into one Markdown report and verdict.

Standard library only, so it runs on any runner without installs.
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Files the scanner must never flag (they contain the patterns themselves).
DEFAULT_IGNORES = [
    "scripts/scanner.py",
    ".github/workflows/security-scan.yml",
    "scan-results/",
    ".git/",
    "node_modules/",
]
MAX_FILE_BYTES = 5 * 1024 * 1024

# (id, severity, description, regex)
RULES = [
    # --- Reverse shells / remote access ---------------------------------
    ("reverse-shell-bash", "critical", "Bash reverse shell via /dev/tcp",
     r"(?:ba)?sh\s+-i\s*[>&]+\s*/dev/(?:tcp|udp)/"),
    ("reverse-shell-nc", "critical", "Netcat spawning a shell",
     r"\b(?:nc|ncat|netcat)\b[^\n]{0,80}\s-(?:e|c)\s+/bin/(?:ba)?sh"),
    ("reverse-shell-python", "critical", "Python socket wired to a shell",
     r"socket\.socket\([^\n]*\)[\s\S]{0,300}(?:os\.dup2|pty\.spawn)[\s\S]{0,200}/bin/(?:ba)?sh"),
    ("reverse-shell-mkfifo", "critical", "mkfifo/nc reverse shell",
     r"mkfifo\s+\S+[^\n]{0,120}\b(?:nc|ncat)\b"),
    # --- Download-and-execute -------------------------------------------
    ("curl-pipe-shell", "high", "Remote script piped straight into a shell",
     r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"),
    ("powershell-download-exec", "critical", "PowerShell download-and-execute",
     r"(?i)(?:IEX|Invoke-Expression)[^\n]{0,120}(?:DownloadString|Net\.WebClient|Invoke-WebRequest)"),
    ("powershell-encoded", "high", "PowerShell encoded command",
     r"(?i)powershell(?:\.exe)?[^\n]{0,60}\s-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{40,}"),
    # --- Obfuscated execution -------------------------------------------
    ("eval-base64-js", "critical", "eval of base64-decoded data (JS)",
     r"\b(?:eval|Function)\s*\(\s*(?:atob\s*\(|Buffer\.from\([^)]*['\"]base64['\"])"),
    ("eval-base64-py", "critical", "exec/eval of base64/zlib-decoded data (Python)",
     r"\b(?:exec|eval)\s*\(\s*(?:compile\s*\()?\s*(?:base64\.b64decode|zlib\.decompress|codecs\.decode|marshal\.loads|bytes\.fromhex)"),
    ("eval-base64-php", "critical", "eval of decoded data (PHP webshell pattern)",
     r"(?i)\b(?:eval|assert|preg_replace)\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\("),
    ("php-webshell", "critical", "PHP webshell executing request input",
     r"(?i)\b(?:system|exec|shell_exec|passthru|popen|proc_open|eval|assert)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)"),
    ("fromcharcode-eval", "high", "eval of String.fromCharCode payload",
     r"eval\s*\(\s*String\.fromCharCode\s*\("),
    ("hex-escaped-blob", "medium", "Long run of hex-escaped bytes (possible obfuscated payload)",
     r"(?:\\x[0-9a-fA-F]{2}){60,}"),
    # --- Crypto miners ----------------------------------------------------
    ("cryptominer", "critical", "Cryptocurrency miner reference",
     r"(?i)\b(?:xmrig|xmr-stak|cpuminer|minerd|coinhive|cryptonight|nicehash)\b|stratum\+(?:tcp|ssl)://"),
    # --- Exfiltration endpoints ------------------------------------------
    ("exfil-discord-webhook", "high", "Discord webhook URL (common exfiltration channel)",
     r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+"),
    ("exfil-telegram-bot", "high", "Telegram bot API call (common exfiltration channel)",
     r"https://api\.telegram\.org/bot\d+:[\w-]+/send"),
    ("exfil-tunnel-paste", "medium", "Request-bin / tunnel / paste service endpoint",
     r"(?i)https?://[\w.-]*(?:ngrok\.io|ngrok-free\.app|pipedream\.net|requestbin\.net|webhook\.site|interact\.sh|oast\.(?:fun|me|pro|live|site|online)|burpcollaborator\.net|pastebin\.com/raw)"),
    # --- Credential theft -------------------------------------------------
    ("credential-file-access", "high", "Reads sensitive credential files",
     r"(?:~|\$HOME|os\.homedir\(\)|expanduser\(['\"]~)[^\n]{0,40}(?:\.ssh/id_(?:rsa|ed25519|ecdsa)|\.aws/credentials|\.npmrc|\.pypirc|\.docker/config\.json|\.kube/config|\.git-credentials)"),
    ("browser-credential-theft", "critical", "Accesses browser saved passwords / cookies DB",
     r"(?i)(?:Login Data|Local State|Cookies)['\"][^\n]{0,120}(?:Chrome|Chromium|Edge|Brave)|(?:Chrome|Chromium|Edge|Brave)[^\n]{0,120}['\"](?:Login Data|Cookies)['\"]"),
    ("shadow-file", "high", "Reads /etc/shadow",
     r"/etc/shadow\b"),
    ("env-dump-exfil", "high", "Dumps all environment variables to a network call",
     r"(?:JSON\.stringify\(\s*process\.env\s*\)|dict\(\s*os\.environ\s*\))[^\n]{0,200}(?:fetch|axios|request|http|post|urlopen)"
     r"|(?:fetch|axios|request|https?\.request|requests\.post|urlopen)\b[^\n]{0,200}(?:JSON\.stringify\(\s*process\.env\s*\)|dict\(\s*os\.environ\s*\))"),
    # --- Destructive / persistence ---------------------------------------
    ("rm-rf-root", "critical", "Recursive delete of filesystem root or home",
     r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?[a-zA-Z]*\s+(?:--no-preserve-root\s+)?(?:/|/\*|~|\$HOME)(?=\s|$|;|&|\")"),
    ("fork-bomb", "critical", "Fork bomb",
     r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
    ("persistence-cron", "high", "Writes to crontab / systemd / shell rc for persistence",
     r"(?:crontab\s+-[^l\s]*\s*-?|>>?\s*(?:~|\$HOME)/\.(?:bashrc|zshrc|profile|bash_profile)\b|/etc/cron\.|/etc/systemd/system/[^\s'\"]+\.service)"),
    ("disable-security", "high", "Disables security tooling / history",
     r"(?i)(?:setenforce\s+0|ufw\s+disable|Set-MpPreference\s+-DisableRealtimeMonitoring\s+\$?true|unset\s+HISTFILE|history\s+-c\b)"),
]

# Rules that only apply to particular file names.
FILE_RULES = [
    # npm install hooks that execute network/shell code
    ("npm-install-hook", "high", "npm install-time script runs network / shell code",
     re.compile(r"(?:^|/)package\.json$"),
     r"\"(?:preinstall|install|postinstall|prepare)\"\s*:\s*\"[^\"]*(?:curl|wget|node\s+-e|bash\s+-c|sh\s+-c|powershell|http)"),
    # setup.py doing network on install
    ("setup-py-network", "high", "setup.py performs network calls at install time",
     re.compile(r"(?:^|/)setup\.py$"),
     r"(?:urllib\.request|requests\.(?:get|post)|urlopen|socket\.socket|subprocess\.)"),
    # --- Force-push malware campaign seen on this account (Nov-Dec 2026) ---
    ("vscode-autorun-task", "critical", "VS Code task that runs automatically when the folder is opened",
     re.compile(r"(?:^|/)\.vscode/tasks\.json$"),
     r"\"runOn\"\s*:\s*\"folderOpen\""),
    ("vscode-autorun-settings", "high", "VS Code settings that allow tasks to auto-run",
     re.compile(r"(?:^|/)\.vscode/settings\.json$"),
     r"\"task\.allowAutomaticTasks\"\s*:\s*(?:\"on\"|true)"),
    ("npm-hidden-init-hook", "critical", "package.json script runs a hidden loader (node init)",
     re.compile(r"(?:^|/)package\.json$"),
     r"\"[^\"]+\"\s*:\s*\"[^\"]*\bnode\s+\.?/?init(?:\.js)?\b[^\"]*&&"),
    ("blockchain-loader", "critical", "Downloads code hidden in a blockchain transaction and runs it (EtherHiding)",
     re.compile(r"\.(py|js|cjs|mjs|ts)$|(^|/)init$"),
     r"eth_getTransactionByHash|api\.ethplorer\.io|getAddressTransactions|0x3b1574417524c11a7403c4b232CAcBb320CceBC6"),
    ("gitignore-config-bat", "high", "config.bat hidden through .gitignore (known malware marker)",
     re.compile(r"(?:^|/)\.gitignore$"),
     r"^\s*config\.bat\s*$"),
    # Dangerous GitHub Actions patterns
    ("gha-pr-target-checkout", "high", "pull_request_target workflow checks out untrusted PR code",
     re.compile(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$"),
     r"pull_request_target[\s\S]*ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)"),
    ("gha-script-injection", "high", "Untrusted event data interpolated into a run: script",
     re.compile(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$"),
     r"run:[^\n]*\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|review\.body|head_commit\.message|pull_request\.head\.ref)"),
]

PADDED_PAYLOAD = re.compile(r"\S([ \t]{150,})[^\s]")  # code, then 150+ spaces, then more code on the same line
FONT_EXT = {".ttf", ".otf", ".woff", ".woff2", ".eot"}
FONT_MAGIC = (b"\x00\x01\x00\x00", b"OTTO", b"true", b"wOFF", b"wOF2", b"ttcf")
BIDI_CHARS = re.compile("[\u202a-\u202e\u2066-\u2069]")  # Trojan Source
LONG_BASE64 = re.compile(r"['\"`]([A-Za-z0-9+/]{2000,}={0,2})['\"`]")
SOURCE_EXT = {".js", ".mjs", ".cjs", ".ts", ".py", ".php", ".rb", ".sh", ".bash",
              ".ps1", ".go", ".java", ".cs", ".pl", ".lua", ".jsx", ".tsx"}
BINARY_MAGIC = {
    b"\x7fELF": "ELF executable",
    b"MZ": "Windows PE executable",
    b"\xcf\xfa\xed\xfe": "Mach-O executable",
    b"\xfe\xed\xfa\xcf": "Mach-O executable",
    b"\xca\xfe\xba\xbe": "Mach-O universal / Java class",
}

COMPILED = [(rid, sev, desc, re.compile(rx, re.MULTILINE)) for rid, sev, desc, rx in RULES]
COMPILED_FILE = [(rid, sev, desc, frx, re.compile(rx, re.MULTILINE)) for rid, sev, desc, frx, rx in FILE_RULES]


def load_ignores(root: Path):
    ignores = list(DEFAULT_IGNORES)
    f = root / ".scannerignore"
    if f.exists():
        for line in f.read_text(errors="ignore").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                ignores.append(line)
    return ignores


def is_ignored(rel: str, ignores):
    for ig in ignores:
        if ig.endswith("/") and (rel.startswith(ig) or f"/{ig}" in f"/{rel}"):
            return True
        if rel == ig or Path(rel).match(ig):
            return True
    return False


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def snippet(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    s = text[start: end if end != -1 else len(text)].strip()
    return (s[:160] + "...") if len(s) > 160 else s


def scan_file(path: Path, rel: str):
    findings = []
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return findings
        raw = path.read_bytes()
    except OSError:
        return findings

    def add(rid, sev, desc, line=1, snip=""):
        findings.append({"tool": "heuristics", "rule": rid, "severity": sev,
                         "message": desc, "file": rel, "line": line, "snippet": snip})

    for magic, kind in BINARY_MAGIC.items():
        if raw.startswith(magic):
            # "MZ" is short; require the PE header offset to be sane.
            if magic == b"MZ" and b"PE\x00\x00" not in raw[:1024]:
                continue
            add("committed-binary", "high", f"Committed {kind} - binaries cannot be reviewed")
            return findings
    if path.suffix.lower() in FONT_EXT and not raw.startswith(FONT_MAGIC) and raw[:34] != b"" and \
            not (path.suffix.lower() == ".eot" and len(raw) > 34):
        if re.search(rb"(?:function|=>|require\(|eval\(|var |const |let )", raw[:200000]):
            add("fake-font-script", "critical", "Font file that is really script code (disguised payload)")
            return findings
    if b"\x00" in raw[:8000]:
        return findings  # other binary (images etc.) - left to ClamAV

    text = raw.decode("utf-8", errors="ignore")

    for rid, sev, desc, rx in COMPILED:
        for m in rx.finditer(text):
            add(rid, sev, desc, line_of(text, m.start()), snippet(text, m.start()))
            break  # one hit per rule per file is enough

    for rid, sev, desc, frx, rx in COMPILED_FILE:
        if frx.search(rel):
            m = rx.search(text)
            if m:
                add(rid, sev, desc, line_of(text, m.start()), snippet(text, m.start()))

    m = PADDED_PAYLOAD.search(text)
    if m:
        add("whitespace-padded-payload", "critical",
            "Code hidden after a long run of spaces (pushed off-screen in editors)",
            line_of(text, m.start()), "<code after " + str(len(m.group(1))) + " spaces>")

    m = BIDI_CHARS.search(text)
    if m:
        add("trojan-source-bidi", "high",
            "Hidden Unicode bidirectional control characters (Trojan Source)",
            line_of(text, m.start()), "<hidden bidi character>")

    if path.suffix.lower() in SOURCE_EXT:
        m = LONG_BASE64.search(text)
        if m:
            add("large-encoded-blob", "medium",
                f"Large base64 blob ({len(m.group(1))} chars) embedded in source",
                line_of(text, m.start()), m.group(1)[:40] + "...")
        if "\n" not in text[:20000] and len(text) > 20000 and not rel.endswith((".min.js", ".map")):
            add("minified-unexpected", "low",
                "Very long single-line source file outside a .min.js (possible obfuscation)")
    return findings


def cmd_heuristics(args):
    root = Path(args.root).resolve()
    ignores = load_ignores(root)
    if args.files and Path(args.files).exists():
        rels = [l.strip() for l in Path(args.files).read_text().splitlines() if l.strip()]
    else:
        rels = [str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()]
    findings, scanned = [], 0
    for rel in rels:
        if is_ignored(rel, ignores):
            continue
        p = root / rel
        if not p.is_file() or p.is_symlink():
            continue
        scanned += 1
        findings.extend(scan_file(p, rel))
    out = {"scanned_files": scanned, "findings": findings}
    Path(args.out).write_text(json.dumps(out, indent=2))
    print(f"heuristics: scanned {scanned} files, {len(findings)} findings")


# ---------------------------------------------------------------- report ---

def _load_json(p: Path):
    if not p.exists() or p.stat().st_size == 0:
        return None
    try:
        return json.loads(p.read_text(errors="ignore"))
    except json.JSONDecodeError:
        return None


def _rel(fpath: str) -> str:
    ws = os.environ.get("GITHUB_WORKSPACE", "")
    if ws and fpath.startswith(ws + "/"):
        fpath = fpath[len(ws) + 1:]
    for prefix in ("/repo/", "./"):
        if fpath.startswith(prefix):
            fpath = fpath[len(prefix):]
    return fpath


def collect(d: Path):
    findings, tools = [], {}

    h = _load_json(d / "heuristics.json")
    tools["Malware heuristics"] = h is not None
    if h:
        findings.extend(h.get("findings", []))

    g = _load_json(d / "gitleaks.json")
    tools["Gitleaks (secrets)"] = g is not None
    for x in g or []:
        findings.append({"tool": "gitleaks", "rule": x.get("RuleID", "secret"),
                         "severity": "high",
                         "message": f"Secret detected: {x.get('Description', '')}",
                         "file": x.get("File", ""), "line": x.get("StartLine", 0),
                         "snippet": f"commit {str(x.get('Commit', ''))[:8]}"})

    t = _load_json(d / "trivy.json")
    tools["Trivy (deps / IaC / secrets)"] = t is not None
    for r in (t or {}).get("Results", []) or []:
        tgt = r.get("Target", "")
        for v in r.get("Vulnerabilities", []) or []:
            findings.append({"tool": "trivy", "rule": v.get("VulnerabilityID", ""),
                             "severity": v.get("Severity", "medium").lower(),
                             "message": f"{v.get('PkgName')} {v.get('InstalledVersion')}: "
                                        f"{(v.get('Title') or '')[:90]} (fix: {v.get('FixedVersion') or 'none'})",
                             "file": tgt, "line": 0, "snippet": ""})
        for m in r.get("Misconfigurations", []) or []:
            findings.append({"tool": "trivy", "rule": m.get("ID", ""),
                             "severity": m.get("Severity", "medium").lower(),
                             "message": f"Misconfig: {m.get('Title', '')}",
                             "file": tgt, "line": (m.get("CauseMetadata") or {}).get("StartLine", 0),
                             "snippet": ""})
        for s in r.get("Secrets", []) or []:
            findings.append({"tool": "trivy", "rule": s.get("RuleID", ""),
                             "severity": s.get("Severity", "high").lower(),
                             "message": f"Secret: {s.get('Title', '')}",
                             "file": tgt, "line": s.get("StartLine", 0), "snippet": ""})

    s = _load_json(d / "semgrep.json")
    tools["Semgrep (SAST)"] = s is not None
    sev_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    for r in (s or {}).get("results", []) or []:
        ex = r.get("extra", {})
        findings.append({"tool": "semgrep", "rule": r.get("check_id", "").split(".")[-1],
                         "severity": sev_map.get(ex.get("severity", ""), "medium"),
                         "message": (ex.get("message") or "")[:160].replace("\n", " "),
                         "file": r.get("path", ""), "line": r.get("start", {}).get("line", 0),
                         "snippet": ""})

    c = d / "clamav.log"
    tools["ClamAV (malware signatures)"] = c.exists()
    if c.exists():
        for line in c.read_text(errors="ignore").splitlines():
            if line.endswith(" FOUND"):
                fpath, _, sig = line[:-6].rpartition(": ")
                findings.append({"tool": "clamav", "rule": sig, "severity": "critical",
                                 "message": f"Malware signature match: {sig}",
                                 "file": _rel(fpath),
                                 "line": 0, "snippet": ""})
    return findings, tools


def cmd_report(args):
    d = Path(args.dir)
    findings, tools = collect(d)
    findings.sort(key=lambda f: -SEVERITY_ORDER.get(f["severity"], 0))
    counts = {k: 0 for k in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"] if f["severity"] in counts else "medium"] += 1

    threshold = SEVERITY_ORDER[args.fail_on]
    # "malicious" is reserved for malware evidence (signatures / backdoor patterns).
    # A critical CVE in a dependency or a leaked secret is serious, but it is not malware.
    malware = [f for f in findings if f["tool"] in ("heuristics", "clamav") and f["severity"] == "critical"]
    if malware:
        verdict = "malicious"
    elif any(SEVERITY_ORDER[f["severity"]] >= threshold for f in findings if f["severity"] in SEVERITY_ORDER):
        verdict = "fail"
    else:
        verdict = "pass"

    icon = {"pass": "✅", "fail": "❌", "malicious": "🚨"}[verdict]
    title = {"pass": "No blocking issues found",
             "fail": f"Blocking issues found (threshold: {args.fail_on})",
             "malicious": "CRITICAL: possible malware / backdoor detected"}[verdict]
    ctx = os.environ.get("SCAN_CONTEXT", "")

    md = ["<!-- code-scanner-bot -->", f"## {icon} Code Scanner Bot: {title}", ""]
    if ctx:
        md += [ctx, ""]
    md += ["| Critical | High | Medium | Low |", "|---|---|---|---|",
           f"| {counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} |", "",
           "**Scanners:** " + ", ".join(f"{'✔' if ok else '✖ (did not run)'} {n}" for n, ok in tools.items()), ""]
    if findings:
        md += ["| Severity | Tool | Rule | Location | Details |", "|---|---|---|---|---|"]
        for f in findings[: args.max_rows]:
            loc = f"`{f['file']}`" + (f":{f['line']}" if f.get("line") else "")
            msg = f["message"].replace("|", "\\|")
            if f.get("snippet"):
                msg += f"<br><sub>`{f['snippet'].replace('|', '/').replace('`', '')[:100]}`</sub>"
            md.append(f"| {f['severity'].upper()} | {f['tool']} | {f['rule']} | {loc} | {msg} |")
        if len(findings) > args.max_rows:
            md += ["", f"_...and {len(findings) - args.max_rows} more. Download the `scan-results` artifact for everything._"]
    Path(args.md).write_text("\n".join(md) + "\n")
    by_tool = {}
    for f in findings:
        by_tool.setdefault(f["tool"], {}).setdefault(f["severity"], 0)
        by_tool[f["tool"]][f["severity"]] += 1
    for tool, c in sorted(by_tool.items()):
        print(f"  {tool}: {c}")
    for f in findings[:15]:
        print(f"  [{f['severity'].upper()}] {f['tool']} {f['rule']} {f['file']}:{f.get('line', 0)} - {f['message'][:100]}")
    Path(d / "all-findings.json").write_text(json.dumps(findings, indent=2))

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"verdict={verdict}\n")
            for k in ("critical", "high", "medium", "low"):
                fh.write(f"{k}={counts[k]}\n")
    print(f"verdict={verdict} counts={counts}")


def cmd_malware_files(args):
    """Print the files holding malware evidence (critical heuristics or ClamAV), one per line."""
    findings, _ = collect(Path(args.dir))
    files = sorted({f["file"] for f in findings
                    if f["tool"] in ("heuristics", "clamav") and f["severity"] == "critical" and f["file"]})
    print("\n".join(files))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("heuristics")
    h.add_argument("--root", default=".")
    h.add_argument("--files", help="file with newline-separated paths to scan (default: whole tree)")
    h.add_argument("--out", required=True)
    r = sub.add_parser("report")
    r.add_argument("--dir", required=True)
    r.add_argument("--md", required=True)
    r.add_argument("--fail-on", default="high", choices=list(SEVERITY_ORDER))
    r.add_argument("--max-rows", type=int, default=50)
    m = sub.add_parser("malware-files")
    m.add_argument("--dir", required=True)
    a = ap.parse_args()
    {"heuristics": cmd_heuristics, "report": cmd_report, "malware-files": cmd_malware_files}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
