"""Combine the three modules' findings into one report.

Reads report/surface.json, report/authz.json and report/supply.json (missing files are skipped),
checks the shared format, removes duplicates and writes report/combined.json and report/combined.html.

    python tools/merge_reports.py            # uses ./report
    python tools/merge_reports.py --dir report --out report
"""
from __future__ import annotations

import argparse
import html
import json
import os
import sys
from datetime import datetime, timezone

REQUIRED = ("id", "module", "title", "severity", "target", "evidence", "fix")
SOURCES = ("surface", "authz", "supply")
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
COLORS = {"critical": "#7f1d1d", "high": "#dc2626", "medium": "#d97706", "low": "#16a34a", "info": "#6b7280"}


def load_findings(directory: str):
    findings, problems = [], []
    for name in SOURCES:
        path = os.path.join(directory, name + ".json")
        if not os.path.exists(path):
            problems.append("%s.json not found (skipped)" % name)
            continue
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except ValueError as exc:
            problems.append("%s.json is not valid JSON: %s" % (name, exc))
            continue
        if isinstance(data, dict) and isinstance(data.get("findings"), list):
            data = data["findings"]          # richer files such as authz.json: {"findings": [...], ...}
        if not isinstance(data, list):
            problems.append("%s.json must be a list of findings, or an object with a 'findings' list" % name)
            continue
        for i, item in enumerate(data):
            missing = [k for k in REQUIRED if not isinstance(item, dict) or k not in item]
            if missing:
                problems.append("%s.json item %d is missing: %s" % (name, i, ", ".join(missing)))
            elif str(item["severity"]).lower() not in RANK:
                problems.append("%s.json item %d has unknown severity %r" % (name, i, item["severity"]))
            else:
                item = dict(item, severity=str(item["severity"]).lower())
                findings.append(item)
    return findings, problems


def load_authz_details(directory: str) -> dict:
    """Test results and SSRF indicators from authz.json (they are not findings)."""
    try:
        with open(os.path.join(directory, "authz.json"), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: data[k] for k in ("test_summary", "ssrf_indicators") if k in data}


def render_details(details: dict) -> str:
    e = html.escape
    out = ""
    tests = details.get("test_summary", {}).get("tests", [])
    if "test_summary" in details:
        rows = "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % e(str(t.get(k, "")))
                       for k in ("module", "test", "status", "detail")) for t in tests)
        out += ("<h2>Authorization tests run: %d</h2><table><tr><th>Check</th><th>Test</th><th>Status</th>"
                "<th>Detail</th></tr>%s</table>" % (len(tests), rows))
    indicators = details.get("ssrf_indicators", [])
    if indicators:
        out += "<h2>SSRF indicators (unconfirmed)</h2><ul>%s</ul>" % "".join(
            "<li>%s %s</li>" % (e(str(i.get("method", ""))), e(str(i.get("path", "")))) for i in indicators)
    return out


def merge(findings: list) -> list:
    seen, out = set(), []
    for f in findings:
        key = (f["module"], f["title"], f["target"])
        if key not in seen:
            seen.add(key)
            out.append(f)
    out.sort(key=lambda f: (-RANK[f["severity"]], f["module"], f["id"]))
    return out


def summarize(findings: list) -> dict:
    return {"total": len(findings),
            "by_severity": {s: sum(1 for f in findings if f["severity"] == s) for s in RANK if s != "info"},
            "by_module": {m: sum(1 for f in findings if f["module"] == m) for m in SOURCES}}


def _text(value) -> str:
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)


def render_html(findings: list, summary: dict, problems: list, details: dict = None) -> str:
    e = html.escape
    rows = "".join(
        "<tr><td>%s</td><td>%s</td><td><b style='color:%s'>%s</b></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
        % (e(str(f["id"])), e(str(f["module"])), COLORS[f["severity"]], e(f["severity"].upper()),
           e(str(f["title"])), e(str(f["target"])), e(_text(f["evidence"])), e(str(f["fix"])))
        for f in findings)
    sev = " &middot; ".join("%s: %d" % (e(k), v) for k, v in summary["by_severity"].items())
    mod = " &middot; ".join("%s: %d" % (e(k), v) for k, v in summary["by_module"].items())
    notes = "".join("<li>%s</li>" % e(p) for p in problems)
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'><title>Combined findings</title>"
            "<style>body{font-family:Calibri,Arial,sans-serif;margin:2rem;color:#1f2937}"
            "table{border-collapse:collapse;width:100%%}td,th{border:1px solid #d8dee6;padding:6px 8px;"
            "vertical-align:top;font-size:14px}th{background:#0b1f3a;color:#fff;text-align:left}</style></head><body>"
            "<h1>Combined findings</h1><p>%d findings. %s</p><p>By module. %s</p>%s"
            "<table><tr><th>ID</th><th>Module</th><th>Severity</th><th>Title</th><th>Target</th>"
            "<th>Evidence</th><th>Fix</th></tr>%s</table>%s</body></html>"
            % (summary["total"], sev, mod, ("<h3>Notes</h3><ul>%s</ul>" % notes) if notes else "", rows, render_details(details or {})))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Merge surface, authz and supply findings")
    ap.add_argument("--dir", default="report", help="folder with the three input files")
    ap.add_argument("--out", default=None, help="folder for combined.json/html (default: same as --dir)")
    args = ap.parse_args(argv)
    out_dir = args.out or args.dir
    findings, problems = load_findings(args.dir)
    merged = merge(findings)
    summary = summarize(merged)
    details = load_authz_details(args.dir)
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "combined.json"), "w", encoding="utf-8") as fh:
        json.dump({"generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                   "summary": summary, "notes": problems, "findings": merged, **details}, fh, indent=2)
    with open(os.path.join(out_dir, "combined.html"), "w", encoding="utf-8") as fh:
        fh.write(render_html(merged, summary, problems, details))
    print("Merged %d finding(s): %s" % (summary["total"], summary["by_severity"]))
    for p in problems:
        print("  note: " + p)
    print("Saved %s and %s" % (os.path.join(out_dir, "combined.json"), os.path.join(out_dir, "combined.html")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
