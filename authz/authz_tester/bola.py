"""Evidence-led BOLA checks: owner baseline followed by cross-user access."""
import json
from .findings import make_finding


def _json_path(data, dotted_path):
    value = data
    for part in dotted_path.split("."):
        if isinstance(value, dict) and part in value:
            value = value[part]
        else:
            return None
    return value


def _matches(payload, matcher):
    """Match explicit JSON paths to expected values; no raw substring matching."""
    if not isinstance(payload, (dict, list)) or not isinstance(matcher, dict) or not matcher:
        return False
    return all(_json_path(payload, path) == expected for path, expected in matcher.items())


def run_bola(config, api, tokens, results):
    findings = []
    cases = config.get("tests", {}).get("bola", [])
    for case in cases:
        test_id = case.get("id", "BOLA-UNNAMED")
        owner = case.get("owner")
        actor = case.get("actor")
        object_id = case.get("object_id")
        path_template = case.get("path")
        method = case.get("method", "GET").upper()
        owner_match = case.get("owner_evidence_match")
        foreign_match = case.get("evidence_match")

        if not all((owner, actor, object_id is not None, path_template)) or owner == actor:
            results.add("bola", "inconclusive", test_id,
                        "Distinct owner/actor, object_id and path are required")
            continue
        if owner not in tokens or actor not in tokens:
            results.add("bola", "error", test_id,
                        "Both owner and actor must authenticate successfully")
            continue
        if method not in ("GET", "HEAD"):
            results.add("bola", "skipped", test_id,
                        "Only GET/HEAD are supported by this non-destructive BOLA runner")
            continue
        if not isinstance(owner_match, dict) or not owner_match or not isinstance(foreign_match, dict) or not foreign_match:
            results.add("bola", "inconclusive", test_id,
                        "owner_evidence_match and evidence_match JSON-path matchers are required")
            continue

        path = path_template.replace("{object_id}", str(object_id))
        try:
            baseline = api.request(method, path, tokens[owner])
            if not (200 <= baseline.status_code < 300):
                results.add("bola", "inconclusive", test_id,
                            f"Owner baseline failed with HTTP {baseline.status_code}; cross-user result not tested")
                continue
            try:
                owner_payload = baseline.json()
            except (ValueError, json.JSONDecodeError):
                results.add("bola", "inconclusive", test_id, "Owner baseline did not return JSON")
                continue
            if not _matches(owner_payload, owner_match):
                results.add("bola", "inconclusive", test_id,
                            "Owner baseline did not match configured ownership evidence")
                continue

            cross = api.request(method, path, tokens[actor])
            denied = set(case.get("expected_denied_statuses", [401, 403, 404]))
            if cross.status_code in denied:
                results.add("bola", "passed", test_id,
                            f"Owner baseline verified; non-owner denied with HTTP {cross.status_code}")
                continue
            if not (200 <= cross.status_code < 300):
                results.add("bola", "inconclusive", test_id,
                            f"Owner baseline verified; cross-user request returned HTTP {cross.status_code}")
                continue
            try:
                cross_payload = cross.json()
            except (ValueError, json.JSONDecodeError):
                results.add("bola", "inconclusive", test_id,
                            "Cross-user response was successful but not JSON")
                continue
            if _matches(cross_payload, foreign_match):
                results.add("bola", "failed", test_id,
                            "Non-owner retrieved response matching the configured foreign-object evidence")
                findings.append(make_finding(
                    test_id, case.get("title", "Cross-user object access"), "High",
                    f"{method} {path}",
                    {"owner": owner, "actor": actor, "object_id": str(object_id),
                     "owner_baseline_status": baseline.status_code,
                     "cross_user_status": cross.status_code,
                     "owner_evidence_match": owner_match,
                     "foreign_object_evidence_match": foreign_match},
                    "Enforce server-side object ownership or policy checks for every object operation."
                ))
            else:
                results.add("bola", "inconclusive", test_id,
                            "Cross-user response was successful but foreign-object identity was not confirmed")
        except Exception as exc:
            results.add("bola", "error", test_id, type(exc).__name__)
    return findings
