"""Conservative BFLA checks using explicit role and status policy."""
from .findings import make_finding


def _matches_json(response, matcher):
    if not isinstance(matcher, dict) or not matcher:
        return False
    try:
        payload = response.json()
    except ValueError:
        return False
    for dotted, expected in matcher.items():
        value = payload
        for part in dotted.split("."):
            if isinstance(value, dict) and part in value:
                value = value[part]
            elif isinstance(value, list) and part.isdecimal() and int(part) < len(value):
                value = value[int(part)]
            else:
                return False
        if value != expected:
            return False
    return True


def run_bfla(config, api, tokens, results):
    findings = []
    users = config.get("users", {})
    for case in config.get("tests", {}).get("bfla", []):
        test_id = case.get("id", "BFLA-UNNAMED")
        actor = case.get("actor")
        if actor not in tokens:
            results.add("bfla", "error", test_id, "Actor not authenticated")
            continue
        method = case.get("method", "GET").upper()
        if method not in ("GET", "HEAD", "OPTIONS") and not (
            case.get("disposable_resource") is True
            and config.get("safety", {}).get("allow_destructive", False) is True
        ):
            results.add("bfla", "skipped", test_id,
                        "Non-read method requires disposable_resource=true and allow_destructive=true")
            continue
        path = case.get("path")
        if not path:
            results.add("bfla", "inconclusive", test_id, "A request path is required")
            continue
        role = users.get(actor, {}).get("role", "unknown")
        permitted_roles = set(case.get("permitted_roles", ["admin"]))
        denied = set(case.get("expected_denied_statuses", [401, 403, 404]))
        allowed = set(case.get("expected_allowed_statuses", [200, 201, 202, 204]))
        try:
            response = api.request(method, path, tokens[actor])
        except Exception as exc:
            results.add("bfla", "error", test_id, type(exc).__name__)
            continue

        if role not in permitted_roles:
            if response.status_code in denied:
                results.add("bfla", "passed", test_id,
                            f"Unprivileged role denied with HTTP {response.status_code}")
            elif response.status_code in allowed:
                matcher = case.get("success_evidence_match")
                if _matches_json(response, matcher):
                    results.add("bfla", "failed", test_id,
                                "Unprivileged role received success and configured operation evidence")
                    findings.append(make_finding(
                        test_id, case.get("title", "Unauthorized privileged function access"), "High",
                        f"{method} {path}",
                        {"actor": actor, "actor_role": role,
                         "status_code": response.status_code,
                         "success_evidence_match": matcher},
                        "Enforce server-side function-level role and permission checks."
                    ))
                else:
                    results.add("bfla", "inconclusive", test_id,
                                "Unprivileged role received a success status but operation evidence was not confirmed")
            else:
                results.add("bfla", "inconclusive", test_id,
                            f"Unexpected HTTP {response.status_code} for unprivileged role")
        else:
            if response.status_code in allowed:
                results.add("bfla", "passed", test_id,
                            f"Permitted role received expected success HTTP {response.status_code}")
            else:
                results.add("bfla", "inconclusive", test_id,
                            f"Permitted role returned HTTP {response.status_code}; expected {sorted(allowed)}")
    return findings
