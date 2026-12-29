"""Find known-vulnerable dependencies.

Engines (tried in this order with --engine auto):
  1. osv-scanner  - reads lockfiles itself (recommended; install from its GitHub page)
  2. OSV web API  - package names and versions only are sent to api.osv.dev
Packages come from Syft's CycloneDX SBOM if syft is installed, otherwise from
requirements.txt and package-lock.json files found in the project folder.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from .finding import Finding

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", ".tox"}
ECOSYSTEMS = {"npm": "npm", "pypi": "PyPI", "golang": "Go", "maven": "Maven",
              "cargo": "crates.io", "gem": "RubyGems", "nuget": "NuGet", "composer": "Packagist"}
SEVERITY_MAP = {"LOW": "low", "MODERATE": "medium", "MEDIUM": "medium",
                "HIGH": "high", "CRITICAL": "critical"}
SEV_POINTS = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class DepsError(Exception):
    """Dependency scanning failed (tool missing, network down, bad output)."""


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    ecosystem: str


# --------------------------------------------------------------------------- parsing

def parse_requirements(text: str):
    """Return (pinned packages, unpinned lines)."""
    pkgs, unpinned = [], []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "-", "git+", "http")):
            continue
        line = line.split(" #", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._!+-]+)", line)
        if m:
            pkgs.append(Package(m.group(1), m.group(2), "PyPI"))
        else:
            unpinned.append(line)
    return pkgs, unpinned


def parse_package_lock(obj: dict):
    pkgs = set()
    if isinstance(obj.get("packages"), dict):               # lockfile v2 / v3
        for key, val in obj["packages"].items():
            if not key or not isinstance(val, dict) or val.get("link"):
                continue
            name = val.get("name") or key.split("node_modules/")[-1]
            if val.get("version"):
                pkgs.add(Package(name, val["version"], "npm"))
    else:                                                    # lockfile v1
        def walk(deps):
            for name, val in (deps or {}).items():
                if isinstance(val, dict):
                    if val.get("version"):
                        pkgs.add(Package(name, val["version"], "npm"))
                    walk(val.get("dependencies"))
        walk(obj.get("dependencies"))
    return sorted(pkgs, key=lambda p: (p.name, p.version))


def parse_purl(purl: str):
    m = re.match(r"^pkg:([a-z]+)/([^?#]+)", purl)
    if not m:
        return None
    eco = ECOSYSTEMS.get(m.group(1))
    path = urllib.parse.unquote(m.group(2))
    if not eco or "@" not in path:
        return None
    name, version = path.rsplit("@", 1)
    if m.group(1) == "maven":
        name = name.replace("/", ":", 1)
    return Package(name, version, eco)


def parse_cyclonedx(obj: dict):
    pkgs = set()
    for comp in obj.get("components", []) or []:
        p = parse_purl(comp.get("purl", "") or "")
        if p:
            pkgs.add(p)
    return sorted(pkgs, key=lambda p: (p.ecosystem, p.name, p.version))


def collect_manifest_packages(root: str):
    pkgs, notes = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            try:
                if fn.startswith("requirements") and fn.endswith(".txt"):
                    with open(full, encoding="utf-8", errors="ignore") as fh:
                        found, unpinned = parse_requirements(fh.read())
                    pkgs += found
                    if unpinned:
                        notes.append("%s: %d unpinned line(s) not checked" % (full, len(unpinned)))
                elif fn == "package-lock.json":
                    with open(full, encoding="utf-8") as fh:
                        pkgs += parse_package_lock(json.load(fh))
            except (OSError, ValueError) as exc:
                notes.append("Could not read %s: %s" % (full, exc))
    return sorted(set(pkgs), key=lambda p: (p.ecosystem, p.name, p.version)), notes


# --------------------------------------------------------------------------- external tools

def _run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=900)


def run_syft(root: str, run=_run) -> dict:
    p = run(["syft", "dir:" + root, "-o", "cyclonedx-json"])
    if p.returncode != 0 or not p.stdout.strip().startswith("{"):
        raise DepsError("syft failed: " + (p.stderr or "no output")[:300])
    return json.loads(p.stdout)


def run_osv_scanner(root: str, run=_run) -> dict:
    last = None
    for cmd in (["osv-scanner", "scan", "source", "-r", root, "--format", "json"],
                ["osv-scanner", "-r", root, "--json"]):
        last = run(cmd)
        if last.returncode in (0, 1) and last.stdout.strip().startswith("{"):
            return json.loads(last.stdout)
    raise DepsError("osv-scanner failed: " + ((last.stderr if last else "") or "no output")[:300])


def parse_osv_scanner(obj: dict):
    """-> list of (Package, vuln dict, severity override or None)"""
    entries = []
    for res in obj.get("results", []) or []:
        for pk in res.get("packages", []) or []:
            info = pk.get("package", {})
            package = Package(info.get("name", "?"), info.get("version", "?"),
                              info.get("ecosystem", "?"))
            sev_by_id = {}
            for g in pk.get("groups", []) or []:
                sev = _cvss_to_severity(g.get("max_severity"))
                for vid in g.get("ids", []) or []:
                    sev_by_id[vid] = sev
            for v in pk.get("vulnerabilities", []) or []:
                entries.append((package, v, sev_by_id.get(v.get("id"))))
    return entries


def _cvss_to_severity(value):
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


# --------------------------------------------------------------------------- OSV web API

def _http_post(url: str, payload: dict) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode("utf-8"))


def _http_get(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.loads(r.read().decode("utf-8"))


def osv_lookup(packages, post=_http_post, get=_http_get, max_details: int = 500):
    """-> list of (Package, vuln dict, None)"""
    pkgs = sorted(set(packages), key=lambda p: (p.ecosystem, p.name, p.version))
    ids_for = {}
    try:
        for i in range(0, len(pkgs), 500):
            chunk = pkgs[i:i + 500]
            body = {"queries": [{"package": {"name": p.name, "ecosystem": p.ecosystem},
                                 "version": p.version} for p in chunk]}
            resp = post(OSV_BATCH, body)
            for p, r in zip(chunk, resp.get("results", [])):
                ids_for[p] = [v["id"] for v in (r or {}).get("vulns", []) if "id" in v]
        details = {}
        wanted = sorted({vid for ids in ids_for.values() for vid in ids})[:max_details]
        for vid in wanted:
            details[vid] = get(OSV_VULN + urllib.parse.quote(vid))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise DepsError("Could not reach api.osv.dev (%s). Check the internet connection, "
                        "or install osv-scanner." % exc)
    return [(p, details[vid], None) for p, ids in ids_for.items() for vid in ids if vid in details]


# --------------------------------------------------------------------------- findings

def vuln_severity(v: dict) -> str:
    s = (v.get("database_specific") or {}).get("severity")
    return SEVERITY_MAP.get(str(s).upper(), "medium")


def fixed_versions(v: dict, pkg: Package) -> list:
    out = []
    for a in v.get("affected", []) or []:
        if (a.get("package") or {}).get("name", "").lower() != pkg.name.lower():
            continue
        for r in a.get("ranges", []) or []:
            out += [e["fixed"] for e in r.get("events", []) or [] if "fixed" in e]
    return sorted(set(out))


def _group_by_alias(entries):
    """Merge advisories that describe the same flaw (GHSA, CVE, PYSEC ...)."""
    groups = []   # each: dict(package, vulns[], ids set, sev)
    for pkg, vuln, sev in entries:
        ids = {vuln.get("id")} | set(vuln.get("aliases") or [])
        for g in groups:
            if g["package"] == pkg and g["ids"] & ids:
                g["ids"] |= ids
                g["vulns"].append(vuln)
                g["sev"] = g["sev"] or sev
                break
        else:
            groups.append({"package": pkg, "vulns": [vuln], "ids": ids, "sev": sev})
    return groups


def findings_from_vulns(entries) -> list:
    findings = []
    for g in _group_by_alias(entries):
        pkg, vulns = g["package"], g["vulns"]
        primary = vulns[0]
        sev = g["sev"] or max((vuln_severity(v) for v in vulns), key=lambda s: SEV_POINTS[s])
        cves = sorted(i for i in g["ids"] if i and i.startswith("CVE-"))
        label = cves[0] if cves else primary.get("id", "?")
        fixed = sorted({f for v in vulns for f in fixed_versions(v, pkg)})
        summary = (primary.get("summary") or "").strip() or "Known vulnerability"
        findings.append(Finding(
            id="", module="supply",
            title="%s %s is affected by %s" % (pkg.name, pkg.version, label),
            severity=sev,
            target="%s:%s@%s" % (pkg.ecosystem, pkg.name, pkg.version),
            evidence="%s. IDs: %s" % (summary, ", ".join(sorted(i for i in g["ids"] if i))),
            fix=("Upgrade %s to a fixed version (for example %s)." % (pkg.name, fixed[0]))
            if fixed else "No fixed version listed; replace the package or add a mitigation.",
            category="dependency", points=SEV_POINTS[sev]))
    order = {"critical": 3, "high": 2, "medium": 1, "low": 0}
    findings.sort(key=lambda f: (-order[f.severity], f.target))
    return findings


# --------------------------------------------------------------------------- entry point

def scan_dependencies(root: str, engine: str = "auto", sbom_path: str = None,
                      which=shutil.which):
    """-> (findings, summary dict)"""
    if not os.path.isdir(root):
        raise DepsError("Folder not found: %s" % root)
    notes = []
    have_syft = bool(which("syft"))
    have_osv = bool(which("osv-scanner"))
    packages = []

    if have_syft:
        try:
            sbom = run_syft(root)
            packages = parse_cyclonedx(sbom)
            if sbom_path:
                with open(sbom_path, "w", encoding="utf-8") as fh:
                    json.dump(sbom, fh, indent=2)
        except DepsError as exc:
            notes.append(str(exc))
    elif sbom_path:
        notes.append("syft not installed: no SBOM written")
    if not packages:
        packages, more = collect_manifest_packages(root)
        notes += more

    use = engine
    if engine == "auto":
        use = "osv-scanner" if have_osv else "api"
    if use == "osv-scanner":
        if not have_osv:
            raise DepsError("osv-scanner is not installed")
        entries = parse_osv_scanner(run_osv_scanner(root))
    else:
        if not packages:
            notes.append("No pinned packages found (need requirements.txt or package-lock.json)")
        entries = osv_lookup(packages) if packages else []

    findings = findings_from_vulns(entries)
    counts = {s: sum(1 for f in findings if f.severity == s) for s in ("critical", "high", "medium", "low")}
    if use == "osv-scanner":
        notes.append("osv-scanner also checks packages pulled in by your dependencies")
    summary = {"engine": use, "packages_listed": len(packages),
               "vulnerable_packages": len({f.target for f in findings}),
               "vulnerabilities": len(findings), "by_severity": counts, "notes": notes}
    return findings, summary
