"""Compare two releases of a browser extension and report security regressions.

Inputs can be an unpacked folder, a .zip/.xpi, or a .crx (CRX2 and CRX3).
Nothing is executed: files are only read and pattern-checked.
"""
from __future__ import annotations

import io
import json
import math
import re
import struct
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .finding import Finding, risk_level

MAX_FILES = 5000
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_TOTAL_BYTES = 100 * 1024 * 1024
SCRIPT_EXT = {".js", ".mjs", ".cjs"}
TEXT_EXT = SCRIPT_EXT | {".html", ".htm"}


class ExtensionError(Exception):
    """The extension could not be read safely."""


_STRING_OR_COMMENT = re.compile(
    r"""("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)|//[^\n]*|/\*.*?\*/""", re.S)


def strip_js_comments(text: str) -> str:
    """Remove // and /* */ comments but keep string contents (so URLs survive)."""
    return _STRING_OR_COMMENT.sub(lambda m: m.group(1) or " ", text)


@dataclass
class Extension:
    path: str
    manifest: dict
    files: dict = field(default_factory=dict)  # posix path -> bytes (manifest + text files)

    @property
    def name(self) -> str:
        raw = str(self.manifest.get("name", "?"))
        m = re.fullmatch(r"__MSG_(\w+)__", raw)
        if not m:
            return raw
        for loc in (self.manifest.get("default_locale", "en"), "en"):
            data = self.files.get("_locales/%s/messages.json" % loc)
            if data:
                try:
                    msgs = {k.lower(): v for k, v in json.loads(data.decode("utf-8-sig")).items()}
                    return str(msgs[m.group(1).lower()]["message"])
                except (ValueError, KeyError, TypeError, AttributeError):
                    pass
        return raw

    @property
    def version(self) -> str:
        return str(self.manifest.get("version", "?"))


# --------------------------------------------------------------------------- loading

def _strip_crx(data: bytes) -> bytes:
    if data[:4] != b"Cr24":
        return data
    version = struct.unpack("<I", data[4:8])[0]
    if version == 3:
        header_len = struct.unpack("<I", data[8:12])[0]
        return data[12 + header_len:]
    if version == 2:
        key_len, sig_len = struct.unpack("<II", data[8:16])
        return data[16 + key_len + sig_len:]
    raise ExtensionError("Unsupported CRX version %d" % version)


def _safe_name(name: str) -> str:
    n = name.replace("\\", "/")
    parts = PurePosixPath(n).parts
    if n.startswith("/") or ".." in parts or re.match(r"^[A-Za-z]:", n):
        raise ExtensionError("Unsafe path inside archive: %r" % name)
    return PurePosixPath(n).as_posix()


def _wanted(rel: str) -> bool:
    return (rel == "manifest.json" or Path(rel).suffix.lower() in TEXT_EXT
            or bool(re.match(r"^_locales/[^/]+/messages\.json$", rel)))


def _loads_manifest(raw: bytes):
    text = raw.decode("utf-8-sig")
    try:
        return json.loads(text)
    except ValueError:                       # Chrome also accepts comments in manifest.json
        return json.loads(strip_js_comments(text))


def load_extension(path: str) -> Extension:
    p = Path(path)
    files: dict = {}
    if p.is_dir():
        count = total = 0
        for f in sorted(p.rglob("*")):
            if f.is_symlink() or not f.is_file():
                continue
            count += 1
            if count > MAX_FILES:
                raise ExtensionError("Too many files (limit %d)" % MAX_FILES)
            rel = f.relative_to(p).as_posix()
            size = f.stat().st_size
            total += size
            if total > MAX_TOTAL_BYTES:
                raise ExtensionError("Extension is larger than the safety limit")
            if _wanted(rel) and size <= MAX_FILE_BYTES:
                files[rel] = f.read_bytes()
    elif p.is_file():
        try:
            zf = zipfile.ZipFile(io.BytesIO(_strip_crx(p.read_bytes())))
        except zipfile.BadZipFile as exc:
            raise ExtensionError("Not a valid zip/crx/xpi: %s" % exc)
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if len(infos) > MAX_FILES:
            raise ExtensionError("Too many files (limit %d)" % MAX_FILES)
        total = 0
        for info in infos:
            rel = _safe_name(info.filename)
            total += info.file_size
            if total > MAX_TOTAL_BYTES:
                raise ExtensionError("Extension is larger than the safety limit")
            if _wanted(rel):
                with zf.open(info) as fh:
                    data = fh.read(MAX_FILE_BYTES + 1)
                if len(data) <= MAX_FILE_BYTES:
                    files[rel] = data
    else:
        raise ExtensionError("Path not found: %s" % path)

    if "manifest.json" not in files:
        raise ExtensionError("manifest.json not found in %s" % path)
    try:
        manifest = _loads_manifest(files["manifest.json"])
    except ValueError as exc:
        raise ExtensionError("manifest.json is not valid JSON: %s" % exc)
    if not isinstance(manifest, dict):
        raise ExtensionError("manifest.json must contain a JSON object")
    return Extension(path=str(path), manifest=manifest, files=files)


# --------------------------------------------------------------------------- manifest facts

HIGH_PERMS = {
    "debugger", "nativeMessaging", "webRequestBlocking", "webRequest", "cookies",
    "management", "proxy", "history", "tabCapture", "desktopCapture", "pageCapture",
    "privacy",
}
MEDIUM_PERMS = {
    "tabs", "scripting", "downloads", "clipboardRead", "browsingData",
    "declarativeNetRequest", "declarativeNetRequestWithHostAccess", "webNavigation",
    "contentSettings", "geolocation", "identity", "topSites", "bookmarks",
}
TIER_POINTS = {"high": 3, "medium": 2, "low": 1}


def _is_host(p: str) -> bool:
    return p == "<all_urls>" or "://" in p


def is_broad_host(h: str) -> bool:
    """True for patterns that match (almost) every website."""
    return h == "<all_urls>" or bool(re.match(r"^(\*|https?|ftp|wss?)://\*(/.*)?$", h))


def _as_list(value) -> list:
    return [x for x in value if isinstance(x, str)] if isinstance(value, list) else []


def _split(perms: list, hosts: list):
    api, host = set(), set(hosts)
    for p in perms:
        (host if _is_host(p) else api).add(p)
    return api, host


def permission_facts(m: dict) -> dict:
    api, hosts = _split(_as_list(m.get("permissions")), _as_list(m.get("host_permissions")))
    o_api, o_hosts = _split(_as_list(m.get("optional_permissions")),
                            _as_list(m.get("optional_host_permissions")))
    return {"api": api, "hosts": hosts, "opt_api": o_api, "opt_hosts": o_hosts}


def content_script_matches(m: dict) -> set:
    out = set()
    for cs in m.get("content_scripts", []) or []:
        if isinstance(cs, dict):
            out.update(_as_list(cs.get("matches")))
    return out


def war_matches(m: dict) -> set:
    out = set()
    for entry in m.get("web_accessible_resources", []) or []:
        if isinstance(entry, dict):
            out.update(_as_list(entry.get("matches")))
        elif isinstance(entry, str):      # Manifest V2 style: open to every site
            out.add("<all_urls>")
    return out


def externally_connectable(m: dict) -> set:
    ec = m.get("externally_connectable")
    return set(_as_list(ec.get("matches"))) if isinstance(ec, dict) else set()


# --------------------------------------------------------------------------- CSP

_SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def csp_policies(m: dict) -> dict:
    c = m.get("content_security_policy")
    if isinstance(c, str):
        return {"extension_pages": c}
    if isinstance(c, dict):
        return {k: v for k, v in c.items() if isinstance(v, str)}
    return {}


def parse_csp(policy: str) -> dict:
    out: dict = {}
    for part in policy.split(";"):
        toks = part.split()
        if toks:
            out.setdefault(toks[0].lower(), set()).update(toks[1:])
    return out


def csp_risks(policy: str) -> dict:
    """Return {(directive, token): severity} for risky sources in script-related directives."""
    risks = {}
    d = parse_csp(policy)
    for name in ("script-src", "script-src-elem", "default-src", "object-src"):
        for tok in d.get(name, ()):
            t = tok.lower()
            if t in ("'unsafe-eval'", "'unsafe-inline'", "*", "http:", "https:"):
                risks[(name, tok)] = "high"
            elif t in ("'wasm-unsafe-eval'", "data:", "blob:"):
                risks[(name, tok)] = "medium"
            elif not t.startswith("'") and ("://" in t or "." in t):
                risks[(name, tok)] = "high"      # remote host
    return risks


# --------------------------------------------------------------------------- code rules

@dataclass(frozen=True)
class Rule:
    key: str
    title: str
    regex: "re.Pattern"
    severity: str
    points: int
    fix: str
    html_only: bool = False


RULES = [
    Rule("eval", "eval() calls", re.compile(r"\beval\s*\("), "high", 4,
         "Remove eval(); parse data with JSON.parse or use normal functions."),
    Rule("new-function", "new Function() calls", re.compile(r"\bnew\s+Function\s*\("), "high", 4,
         "Remove dynamic function construction."),
    Rule("timer-string", "setTimeout/setInterval with a string",
         re.compile(r"\bset(?:Timeout|Interval)\s*\(\s*[\"'`]"), "medium", 2,
         "Pass a function instead of a string."),
    Rule("remote-import", "Remote code import",
         re.compile(r"\b(?:importScripts|import)\s*\(\s*[\"'`]https?://"), "high", 4,
         "Bundle the script inside the extension instead of loading it from a server."),
    Rule("remote-script-tag", "Remote <script> tag",
         re.compile(r"<script[^>]*\ssrc\s*=\s*[\"']?https?://", re.I), "high", 4,
         "Ship the script inside the extension package.", html_only=True),
    Rule("script-element", "Script element created at runtime",
         re.compile(r"createElement\(\s*[\"']script[\"']\s*\)"), "medium", 2,
         "Avoid injecting script elements; keep code in the package."),
    Rule("execute-script-code", "executeScript with a code string",
         re.compile(r"executeScript\s*\([^)]*\bcode\s*:"), "high", 4,
         "Use files or functions with scripting.executeScript, never a code string."),
    Rule("document-write", "document.write calls",
         re.compile(r"document\.write(?:ln)?\s*\("), "medium", 1,
         "Use DOM methods such as textContent."),
    Rule("inner-html", "innerHTML / insertAdjacentHTML assignments",
         re.compile(r"\.(?:innerHTML|outerHTML)\s*=(?!=)|insertAdjacentHTML\s*\("), "low", 1,
         "Prefer textContent or sanitised templates."),
]


def scan_rules(ext: Extension) -> dict:
    """rule key -> (total matches, {file: matches})"""
    result = {}
    for rule in RULES:
        per_file = {}
        for rel, data in ext.files.items():
            suffix = Path(rel).suffix.lower()
            if suffix not in TEXT_EXT:
                continue
            if rule.html_only and suffix not in (".html", ".htm"):
                continue
            text = data.decode("utf-8", errors="ignore")
            if suffix in SCRIPT_EXT:
                text = strip_js_comments(text)     # ignore matches inside comments
            n = len(rule.regex.findall(text))
            if n:
                per_file[rel] = n
        result[rule.key] = (sum(per_file.values()), per_file)
    return result


# --------------------------------------------------------------------------- obfuscation

HEX_IDENT = re.compile(r"\b_0x[0-9a-fA-F]{3,}\b")
ESCAPES = re.compile(r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}")
B64_LITERAL = re.compile(r"[\"'`][A-Za-z0-9+/]{200,}={0,2}[\"'`]")
FROM_CHAR = re.compile(r"String\.fromCharCode")
ROTATOR = re.compile(r"while\s*\(\s*!!\s*\[\s*\]\s*\)")
ENCODED_ONLY = re.compile(r"^[A-Za-z0-9+/=_-]+$")
LONG_LITERAL = re.compile(r"\"([^\"\\\n]{100,})\"|'([^'\\\n]{100,})'")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def obfuscation_reasons(text: str) -> list:
    reasons = []
    n = len(HEX_IDENT.findall(text))
    if n >= 10:
        reasons.append("obfuscator-style names (_0x...) x%d" % n)
    n = len(ESCAPES.findall(text))
    if n >= 300:
        reasons.append("many escape sequences x%d" % n)
    if B64_LITERAL.search(text):
        reasons.append("very long encoded string")
    n = len(FROM_CHAR.findall(text))
    if n >= 30:
        reasons.append("String.fromCharCode x%d" % n)
    if ROTATOR.search(text):
        reasons.append("array-rotation loop pattern")
    for m in LONG_LITERAL.finditer(text):
        lit = m.group(1) or m.group(2)
        if ENCODED_ONLY.match(lit) and shannon_entropy(lit) > 4.8:
            reasons.append("high-entropy encoded string")
            break
    return reasons


def obfuscated_files(ext: Extension) -> dict:
    out = {}
    for rel, data in ext.files.items():
        if Path(rel).suffix.lower() in SCRIPT_EXT:
            reasons = obfuscation_reasons(data.decode("utf-8", errors="ignore"))
            if reasons:
                out[rel] = reasons
    return out


# --------------------------------------------------------------------------- diff

def _tier(perm: str) -> str:
    return "high" if perm in HIGH_PERMS else "medium" if perm in MEDIUM_PERMS else "low"


def diff_extensions(old: Extension, new: Extension) -> list:
    findings: list = []
    target = new.path

    def add(title, severity, category, evidence, fix, points):
        findings.append(Finding(id="", module="supply", title=title, severity=severity,
                                target=target, evidence=evidence, fix=fix,
                                category=category, points=points))

    om, nm = old.manifest, new.manifest
    of, nf = permission_facts(om), permission_facts(nm)

    # Manifest version downgrade and update source
    try:
        if int(nm.get("manifest_version", 0)) < int(om.get("manifest_version", 0)):
            add("Manifest version downgraded", "high", "manifest",
                "manifest_version %s -> %s" % (om.get("manifest_version"), nm.get("manifest_version")),
                "Stay on Manifest V3; V2 allows weaker protections.", 3)
    except (TypeError, ValueError):
        pass
    new_update = nm.get("update_url")
    if isinstance(new_update, str) and new_update != om.get("update_url"):
        if not re.match(r"^https://(clients2\.google\.com|edge\.microsoft\.com|addons\.mozilla\.org)/", new_update):
            add("Update source changed", "high", "manifest",
                "update_url is now %s" % new_update,
                "Updates should come from the official store only.", 4)

    # API permissions (required and optional)
    for key, label, factor in (("api", "New permissions granted", 1),
                               ("opt_api", "New optional permissions", 0.5)):
        added = sorted(nf[key] - of[key] - (of["api"] if key == "opt_api" else set()))
        for tier in ("high", "medium", "low"):
            names = [p for p in added if _tier(p) == tier]
            if not names:
                continue
            pts = max(1, round(TIER_POINTS[tier] * min(len(names), 3) * factor))
            add("%s (%s risk)" % (label, tier), tier, "permissions",
                "Added: " + ", ".join(names),
                "Remove permissions the extension does not need, or ask for them only when used.",
                pts)

    # Host access
    for key, label in (("hosts", "New site access"), ("opt_hosts", "New optional site access")):
        added = sorted(nf[key] - of[key] - (of["hosts"] if key == "opt_hosts" else set()))
        broad = [h for h in added if is_broad_host(h)]
        narrow = [h for h in added if not is_broad_host(h)]
        had_broad = any(is_broad_host(h) for h in of[key])
        if broad and not had_broad:
            add("%s: every website" % label, "high" if key == "hosts" else "medium", "host-access",
                "Added: " + ", ".join(broad),
                "Limit host permissions to the specific sites the extension needs.",
                4 if key == "hosts" else 2)
        if narrow:
            add("%s: specific sites" % label, "low", "host-access",
                "Added: " + ", ".join(narrow[:10]) + (" ..." if len(narrow) > 10 else ""),
                "Confirm each new site is needed.", 1)

    # Content scripts
    o_cs, n_cs = content_script_matches(om), content_script_matches(nm)
    if any(is_broad_host(h) for h in n_cs) and not any(is_broad_host(h) for h in o_cs):
        add("Content scripts now run on every website", "high", "content-scripts",
            "Broad matches: " + ", ".join(sorted(h for h in n_cs if is_broad_host(h))),
            "Restrict content script matches to the needed sites.", 3)

    # Resources and messaging exposed to the web
    if any(is_broad_host(h) for h in war_matches(nm)) and not any(is_broad_host(h) for h in war_matches(om)):
        add("Extension files exposed to every website", "medium", "exposure",
            "web_accessible_resources is now open to all sites",
            "Limit web_accessible_resources matches.", 2)
    if any(is_broad_host(h) for h in externally_connectable(nm)) and \
            not any(is_broad_host(h) for h in externally_connectable(om)):
        add("Any website can message the extension", "medium", "exposure",
            "externally_connectable matches now include every site",
            "List only trusted origins in externally_connectable.", 2)

    # CSP
    o_csp, n_csp = csp_policies(om), csp_policies(nm)
    lines, worst = [], "low"
    for key, policy in n_csp.items():
        old_risks = csp_risks(o_csp.get(key, o_csp.get("extension_pages", "")))
        for (directive, token), sev in sorted(csp_risks(policy).items()):
            if (directive, token) not in old_risks:
                lines.append("%s: %s now allows %s" % (key, directive, token))
                if _SEV_RANK[sev] > _SEV_RANK[worst]:
                    worst = sev
    if lines:
        add("Content-Security-Policy weakened", worst, "csp", "; ".join(lines),
            "Remove the new sources; bundle code inside the extension.", 3)

    # Dynamic code and injection patterns (only increases are reported)
    old_scan, new_scan = scan_rules(old), scan_rules(new)
    for rule in RULES:
        o_total, _ = old_scan[rule.key]
        n_total, n_files = new_scan[rule.key]
        if n_total > o_total:
            where = ", ".join("%s (%d)" % kv for kv in sorted(n_files.items())[:5])
            add(rule.title + (" introduced" if o_total == 0 else " increased"), rule.severity,
                "dynamic-code", "%d -> %d. Files: %s" % (o_total, n_total, where), rule.fix, rule.points)

    # Obfuscation (only newly suspicious files)
    o_obf, n_obf = obfuscated_files(old), obfuscated_files(new)
    fresh = {f: r for f, r in n_obf.items() if f not in o_obf}
    if fresh:
        ev = "; ".join("%s: %s" % (f, ", ".join(r)) for f, r in sorted(fresh.items())[:5])
        add("Obfuscated-looking code appeared", "medium", "obfuscation", ev + ". Review manually.",
            "Ask the vendor why the code is obfuscated; require readable source.", 3)

    order = {"critical": 3, "high": 2, "medium": 1, "low": 0}
    findings.sort(key=lambda f: (-f.points, -order[f.severity], f.title))
    return findings


def score(findings: list) -> int:
    return sum(f.points for f in findings)


def summarize(old: Extension, new: Extension, findings: list) -> dict:
    s = score(findings)
    return {"old": {"name": old.name, "version": old.version},
            "new": {"name": new.name, "version": new.version},
            "score": s, "level": risk_level(s), "findings": len(findings)}
