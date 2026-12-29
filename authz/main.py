import argparse
import logging

from authz_tester.config import load_config
from authz_tester.client import LabClient
from authz_tester.orchestrator import run


def required_identities(config):
    required = set()
    tests = config.get("tests", {})
    for case in tests.get("bola", []):
        required.update(x for x in (case.get("owner"), case.get("actor")) if x)
    for case in tests.get("bfla", []):
        if case.get("actor"):
            required.add(case["actor"])
    return required


def main():
    parser = argparse.ArgumentParser(description="Local-lab API authorization assessment")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--inventory", help="override inventory_path from the config")
    parser.add_argument("--report", help="override report_path from the config")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    cfg = load_config(args.config)
    if args.inventory:
        cfg["inventory_path"] = args.inventory
    if args.report:
        cfg["report_path"] = args.report
    print("[+] Validating target:", cfg["base_url"])
    api = LabClient(cfg)
    tokens = {}
    try:
        print("[+] Authenticating test identities")
        for name, user in cfg.get("users", {}).items():
            if not user.get("enabled", True):
                continue
            if not user.get("username") or not user.get("password"):
                raise ValueError(f"Credentials missing for enabled identity {name}")
            try:
                tokens[name] = api.login(user)
                print(f"[+] Authenticated {name}")
            except Exception as exc:
                if name in required_identities(cfg):
                    raise RuntimeError(
                        f"Required identity {name} failed authentication ({type(exc).__name__}); assessment stopped"
                    ) from exc
                print(f"[!] Optional identity {name} authentication failed: {type(exc).__name__}")

        missing = required_identities(cfg) - tokens.keys()
        if missing:
            raise RuntimeError(f"Required test identities are not authenticated: {', '.join(sorted(missing))}")

        inv, summary, indicators, path, findings = run(cfg, api, tokens)
        print(f"\n[+] Report: {path}\n[+] Findings: {len(findings)}")
        print("[+] Test results:", {k: summary[k] for k in ("passed", "failed", "inconclusive", "skipped", "error")})
        print(f"[+] SSRF indicators (unconfirmed): {len(indicators)}")
    finally:
        api.close()


if __name__ == "__main__":
    main()
