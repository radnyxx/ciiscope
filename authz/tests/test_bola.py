from authz_tester.bola import run_bola
from authz_tester.orchestrator import Results


class Response:
    def __init__(self, status, payload):
        self.status_code = status
        self.payload = payload

    def json(self):
        return self.payload


class API:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, method, path, token=None):
        self.calls.append((method, path, token))
        return self.responses.pop(0)


def config():
    return {"tests": {"bola": [{
        "id": "BOLA-001", "owner": "user_b", "actor": "user_a",
        "object_id": 6, "path": "/rest/basket/{object_id}", "method": "GET",
        "owner_evidence_match": {"data.UserId": 26, "data.id": 6},
        "evidence_match": {"data.UserId": 26, "data.id": 6},
    }]}}


def test_owner_baseline_then_cross_user_foreign_object_is_finding():
    payload = {"status": "success", "data": {"id": 6, "UserId": 26}}
    api = API([Response(200, payload), Response(200, payload)])
    results = Results()
    findings = run_bola(config(), api, {"user_a": "A", "user_b": "B"}, results)
    assert len(findings) == 1
    assert findings[0]["severity"] == "High"
    assert [call[2] for call in api.calls] == ["B", "A"]
    assert results.items[0]["status"] == "failed"


def test_cross_user_denied_after_valid_owner_baseline_passes():
    payload = {"status": "success", "data": {"id": 6, "UserId": 26}}
    api = API([Response(200, payload), Response(403, {"error": "forbidden"})])
    results = Results()
    assert run_bola(config(), api, {"user_a": "A", "user_b": "B"}, results) == []
    assert results.items[0]["status"] == "passed"


def test_failed_owner_baseline_prevents_cross_user_request():
    api = API([Response(404, {"error": "not found"})])
    results = Results()
    assert run_bola(config(), api, {"user_a": "A", "user_b": "B"}, results) == []
    assert results.items[0]["status"] == "inconclusive"
    assert len(api.calls) == 1


def test_raw_substring_is_not_accepted_as_structured_evidence():
    payload = {"message": "data.UserId=26 and data.id=6"}
    api = API([Response(200, {"data": {"id": 6, "UserId": 26}}), Response(200, payload)])
    results = Results()
    assert run_bola(config(), api, {"user_a": "A", "user_b": "B"}, results) == []
    assert results.items[0]["status"] == "inconclusive"
