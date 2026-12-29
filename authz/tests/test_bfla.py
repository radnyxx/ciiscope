from authz_tester.bfla import run_bfla
from authz_tester.orchestrator import Results


class Response:
    def __init__(self, status, payload=None):
        self.status_code = status
        self.payload = payload or {}

    def json(self):
        return self.payload


class API:
    def __init__(self, response): self.response = response
    def request(self, method, path, token=None): return self.response


def config():
    return {
        "users": {"user_a": {"role": "user"}, "admin": {"role": "admin"}},
        "safety": {"allow_destructive": False},
        "tests": {"bfla": [{
            "id": "BFLA-001", "actor": "user_a", "path": "/admin/report",
            "method": "GET", "permitted_roles": ["admin"],
            "expected_denied_statuses": [401, 403, 404],
            "expected_allowed_statuses": [200],
            "success_evidence_match": {"operation": "admin-report-generated"},
        }]},
    }


def test_unprivileged_denial_passes():
    results = Results()
    assert run_bfla(config(), API(Response(403)), {"user_a": "A"}, results) == []
    assert results.items[0]["status"] == "passed"


def test_unprivileged_success_without_effect_evidence_is_inconclusive():
    results = Results()
    assert run_bfla(config(), API(Response(200, {"message": "ok"})), {"user_a": "A"}, results) == []
    assert results.items[0]["status"] == "inconclusive"


def test_unprivileged_success_with_configured_effect_evidence_is_finding():
    results = Results()
    findings = run_bfla(config(), API(Response(200, {"operation": "admin-report-generated"})), {"user_a": "A"}, results)
    assert len(findings) == 1
    assert results.items[0]["status"] == "failed"


def test_list_index_success_evidence_is_supported():
    cfg = config()
    cfg["tests"]["bfla"][0]["success_evidence_match"] = {"data.0.id": 1}
    results = Results()
    response = Response(200, {"data": [{"id": 1}]})

    findings = run_bfla(cfg, API(response), {"user_a": "A"}, results)

    assert len(findings) == 1
    assert results.items[0]["status"] == "failed"


def test_destructive_method_is_skipped_by_default():
    cfg = config()
    cfg["tests"]["bfla"][0]["method"] = "DELETE"
    results = Results()
    assert run_bfla(cfg, API(Response(200)), {"user_a": "A"}, results) == []
    assert results.items[0]["status"] == "skipped"
