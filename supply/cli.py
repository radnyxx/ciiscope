"""Command line interface.

Examples:
  python -m supply scan --ext old.crx new.crx --out report/supply.json
  python -m supply scan --deps ./lab-app --sbom report/sbom.json
  python -m supply scan --deps ./lab-app --ext ext-v1 ext-v2 --fail-on 7
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import deps, extdiff
from .finding import risk_level


def _number(findings):
    for i, f in enumerate(findings, 1):
        f.id = "P3-%03d" % i


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="supply",
                                 description="Supply chain and browser extension analysis (lab use)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan", help="scan dependencies and/or compare extension versions")
    sc.add_argument("--deps", metavar="DIR", help="project folder to scan for vulnerable dependencies")
    sc.add_argument("--ext", nargs=2, metavar=("OLD", "NEW"),
                    help="two extension releases (folder, .zip, .xpi or .crx), oldest first")
    sc.add_argument("--engine", choices=["auto", "osv-scanner", "api"], default="auto")
    sc.add_argument("--sbom", metavar="FILE", help="also write a CycloneDX SBOM here (needs syft)")
    sc.add_argument("--out", default=os.path.join("report", "supply.json"))
    sc.add_argument("--fail-on", type=int, metavar="N",
                    help="exit with code 2 if the extension risk score is N or more")
    args = ap.parse_args(argv)

    if not args.deps and not args.ext:
        ap.error("give --deps and/or --ext")

    findings, summary = [], {}
    try:
        if args.ext:
            old = extdiff.load_extension(args.ext[0])
            new = extdiff.load_extension(args.ext[1])
            ext_findings = extdiff.diff_extensions(old, new)
            summary["extension"] = extdiff.summarize(old, new, ext_findings)
            findings += ext_findings
        if args.deps:
            dep_findings, dep_summary = deps.scan_dependencies(args.deps, args.engine, args.sbom)
            summary["dependencies"] = dep_summary
            findings += dep_findings
    except (extdiff.ExtensionError, deps.DepsError) as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 3

    _number(findings)
    out_dir = os.path.dirname(args.out)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump([f.to_dict() for f in findings], fh, indent=2)
    summary_path = os.path.splitext(args.out)[0] + "_summary.json"
    with open(summary_path, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    if "extension" in summary:
        e = summary["extension"]
        print("Extension: %s %s -> %s" % (e["new"]["name"], e["old"]["version"], e["new"]["version"]))
        print("Risk score %d (%s)" % (e["score"], e["level"].upper()))
    if "dependencies" in summary:
        d = summary["dependencies"]
        print("Dependencies (%s): %d vulnerabilit%s in %d package(s) %s" % (
            d["engine"], d["vulnerabilities"], "y" if d["vulnerabilities"] == 1 else "ies",
            d["vulnerable_packages"], d["by_severity"]))
        for note in d["notes"]:
            print("  note: " + note)
    print()
    for f in findings:
        print("[%-8s] %s  %s" % (f.severity.upper(), f.id, f.title))
        print("           " + f.evidence[:160])
    print("\nSaved %s and %s" % (args.out, summary_path))

    if args.fail_on is not None and "extension" in summary and summary["extension"]["score"] >= args.fail_on:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
