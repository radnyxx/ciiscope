import json
import re

from .findings import make_finding


def _json_path(data, dotted_path):
    value = data
    for key in dotted_path.split("."):
        if not isinstance(value, dict) or key not in value:
            return None
        value = value[key]
    return value


def _is_populated(value):
    return value not in (None, "", {}, [])


def _safe_preview(response, limit=300):
    # Avoid writing obvious credential-like values into the report.
    body = response.text[:limit]
    body = re.sub(
        r'(?i)("?(?:token|access_token|refresh_token|password)"?\s*[:=]\s*")([^"]+)(")',
        r'\1[REDACTED]\3',
        body,
    )
    return body


def run_session_checks(api, protected_path, config, results):
    """
    Test how a configured endpoint responds to unauthenticated credentials.

    A 2xx status alone is NOT treated as a vulnerability. A finding is emitted
    only when configured identity markers are actually present in the response.
    """
    session_cfg = config.get("tests", {}).get("session", {})
    validation = session_cfg.get("response_validation", {})
    identity_paths = validation.get("authenticated_identity_paths", [])
    # Application-specific anonymous response shapes must be explicitly configured.
    # For Juice Shop, {"user": {}} is the observed unauthenticated response.
    anonymous_empty_paths = validation.get("expected_anonymous_empty_paths", [])

    tests = [
        ("missing", None),
        ("malformed", "not-a-valid-token"),
    ]

    # These cases require application-specific values. Do not invent them.
    for optional_name in ("invalid_token", "expired_token"):
        supplied = session_cfg.get(optional_name)
        if supplied:
            tests.append((optional_name.replace("_token", ""), supplied))
        else:
            results.add(
                "session", "skipped", optional_name.replace("_token", ""),
                f"No controlled {optional_name.replace('_', ' ')} configured",
            )

    findings = []
    for label, token in tests:
        try:
            if token is None:
                response = api.request("GET", protected_path)
            elif hasattr(api, "request_untrusted_token"):
                response = api.request_untrusted_token("GET", protected_path, token)
            else:
                response = api.request("GET", protected_path, token)
        except Exception as exc:
            results.add("session", "error", label, type(exc).__name__)
            continue

        status = response.status_code
        if status in (401, 403):
            results.add("session", "passed", label, f"{label} credential rejected ({status})")
            continue

        if not 200 <= status < 300:
            results.add("session", "inconclusive", label, f"Unexpected HTTP status {status}")
            continue

        try:
            payload = response.json()
        except (ValueError, json.JSONDecodeError):
            results.add(
                "session", "inconclusive", label,
                f"HTTP {status} returned non-JSON content; access could not be established",
            )
            continue

        populated_markers = [
            path for path in identity_paths
            if _is_populated(_json_path(payload, path))
        ]

        if populated_markers:
            results.add(
                "session", "failed", label,
                f"HTTP {status} returned authenticated identity data at configured marker(s): "
                + ", ".join(populated_markers),
            )
            findings.append(make_finding(
                f"AUTHZ-SESSION-{label.upper()}",
                f"Unauthenticated request returned authenticated identity data ({label} credential)",
                "High",
                f"GET {protected_path}",
                {
                    "credential_type": label,
                    "status_code": status,
                    "authenticated_identity_markers": populated_markers,
                    "response_preview": _safe_preview(response),
                },
                "Require a valid authenticated session before returning user-specific identity data.",
            ))
            continue

        expected_anonymous = [
            path for path in anonymous_empty_paths
            if _json_path(payload, path) == {}
        ]
        if expected_anonymous:
            results.add(
                "session", "passed", label,
                f"HTTP {status} returned the configured anonymous response shape at: "
                + ", ".join(expected_anonymous),
            )
            continue

        # A 2xx response with an unrecognised body is not enough to prove access
        # or correct rejection, so retain an inconclusive result.
        results.add(
            "session", "inconclusive", label,
            f"HTTP {status} returned no authenticated identity markers and did not "
            "match a configured anonymous response shape",
        )

    return findings
