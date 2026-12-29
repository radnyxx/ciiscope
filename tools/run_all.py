"""Run surface, authz and supply in order, then merge. Run from the repository root.

    python tools/run_all.py http://127.0.0.1:3001 --email you@example.com

Authorization tests use authz/config.yaml (copy it from config.example.yaml).
"""
import argparse
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

import yaml

ROOT = Path(__file__).resolve().parent.parent
REPORT = ROOT / "report"


def stage(name, *args):
    print("\n=== %s ===" % name, flush=True)
    return subprocess.run([sys.executable, *args], cwd=ROOT).returncode


def _target_key(value):
    parsed = urlsplit(value)
    if (parsed.scheme.lower() not in ("http", "https") or not parsed.hostname
            or parsed.username or parsed.password or parsed.query or parsed.fragment):
        raise ValueError("target must be an absolute HTTP(S) URL without credentials, query, or fragment")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("target URL has an invalid port") from exc
    if port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80
    return parsed.scheme.lower(), parsed.hostname.lower().rstrip("."), port, parsed.path.rstrip("/")


def validate_config_target(config_path, target):
    try:
        with open(config_path, encoding="utf-8") as fh:
            config = yaml.safe_load(fh)
    except yaml.YAMLError as exc:
        raise ValueError("authorization config is not valid YAML: %s" % exc) from exc
    if not isinstance(config, dict) or not config.get("base_url"):
        raise ValueError("authorization config must define base_url")
    if _target_key(config["base_url"]) != _target_key(target):
        raise ValueError("runner URL must match authz config base_url (%s)" % config["base_url"])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("url", help="local lab, e.g. http://127.0.0.1:3001")
    ap.add_argument("--email", help="lab test account for the logged-in surface map")
    ap.add_argument("--config", default="authz/config.yaml")
    ap.add_argument("--spec", action="append", default=[], help="OpenAPI, Postman or HAR file")
    args = ap.parse_args()

    config_path = ROOT / args.config
    if not config_path.exists():
        sys.exit("%s not found. Copy authz/config.example.yaml to it and add lab users and tests." % args.config)
    try:
        validate_config_target(config_path, args.url)
    except ValueError as exc:
        ap.error(str(exc))

    # Remove old results so a failed stage cannot show up as a fresh one.
    for pattern in ("surface.json", "authz.json", "supply*.json", "endpoints*", "combined.*"):
        for old in REPORT.glob(pattern):
            old.unlink()

    failed = []
    login = ["--email", args.email] if args.email else []
    if stage("surface", "surface/surface_mapper_v2.py", args.url, *login,
             *[x for s in args.spec for x in ("--spec", str(Path(s).resolve()))]):
        failed.append("surface")
    if not (REPORT / "endpoints.json").exists():
        failed.append("authz (no endpoint list)")
    elif stage("authz", "authz/main.py", "--config", args.config,
               "--inventory", "report/endpoints.json", "--report", "report/authz.json"):
        failed.append("authz")
    if stage("supply", "-m", "supply", "scan", "--deps", "labs/vuln-app",
             "--ext", "labs/ext-v1", "labs/ext-v2"):
        failed.append("supply")
    if stage("merge", "tools/merge_reports.py"):
        failed.append("merge")
    if failed:
        print("\nINCOMPLETE REPORT, failed stages: " + ", ".join(failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
