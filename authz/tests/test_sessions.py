from authz_tester.orchestrator import Results
from authz_tester.sessions import run_session_checks


class FakeResponse:
    def __init__(self, status_code, payload=None, text=None):
        self.status_code = status_code
        self._payload = payload
        self.text = text if text is not None else ("" if payload is None else str(payload))

    def json(self):
        if self._payload is None:
            raise ValueError("not JSON")
        return self._payload


class FakeAPI:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, method, path, token=None):
        self.calls.append((method, path, token))
        return self.responses.pop(0)


def config():
    return {"tests": {"session": {
        "response_validation": {
            "authenticated_identity_paths": ["user.id", "user.email"],
            "expected_anonymous_empty_paths": ["user"],
        }
    }}}


def test_401_is_passed_and_configured_empty_user_response_is_passed():
    api = FakeAPI([
        FakeResponse(401, {"error": "unauthorized"}),
        FakeResponse(200, {"user": {}}),
    ])
    results = Results()

    findings = run_session_checks(api, "/rest/user/whoami", config(), results)

    assert findings == []
    by_test = {item["test"]: item["status"] for item in results.items}
    assert by_test["missing"] == "passed"
    assert by_test["malformed"] == "passed"


def test_populated_identity_in_unauthenticated_response_is_flagged():
    api = FakeAPI([
        FakeResponse(200, {"user": {"id": 17, "email": "lab-user@example.test"}}),
        FakeResponse(403, {"error": "forbidden"}),
    ])
    results = Results()

    findings = run_session_checks(api, "/rest/user/whoami", config(), results)

    assert len(findings) == 1
    assert findings[0]["severity"] == "High"
    by_test = {item["test"]: item["status"] for item in results.items}
    assert by_test["missing"] == "failed"
    assert by_test["malformed"] == "passed"


def test_unrecognised_2xx_response_remains_inconclusive():
    api = FakeAPI([
        FakeResponse(200, {"message": "unexpected response"}),
        FakeResponse(200, {"message": "unexpected response"}),
    ])
    results = Results()

    findings = run_session_checks(api, "/rest/user/whoami", config(), results)

    assert findings == []
    by_test = {item["test"]: item["status"] for item in results.items}
    assert by_test["missing"] == "inconclusive"
    assert by_test["malformed"] == "inconclusive"


def test_optional_invalid_and_expired_token_checks_are_marked_skipped():
    api = FakeAPI([
        FakeResponse(401, {"error": "unauthorized"}),
        FakeResponse(401, {"error": "unauthorized"}),
    ])
    results = Results()

    run_session_checks(api, "/rest/user/whoami", config(), results)

    by_test = {item["test"]: item["status"] for item in results.items}
    assert by_test["invalid"] == "skipped"
    assert by_test["expired"] == "skipped"
