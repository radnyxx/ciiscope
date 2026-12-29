import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import pytest
import requests

import surface_mapper_v2 as sm
from tools import merge_reports


def _jwt(user_id):
    payload = base64.urlsafe_b64encode(json.dumps({"data": {"id": user_id}}).encode()).decode().rstrip("=")
    return "hdr.%s.sig" % payload


TOKEN = _jwt(7)
JS = ('a("/api/Users");b("/rest/user/login");c("/rest/track-order/");d("/rest/basket/");'
      'e("/rest/products");f("/search");g("/about");h("/wallet");')


class Lab(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json", extra=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def unexpected(self, p):
        self.send(500, "<pre>Error: Unexpected path: %s</pre>" % p, "text/html")

    def do_GET(self):
        p = urlparse(self.path).path
        authed = self.headers.get("Authorization") == "Bearer " + TOKEN
        if p == "/":
            self.send(200, '<html><script src="/main.js"></script></html>', "text/html",
                      {"Set-Cookie": "sid=abc; Path=/", "X-Powered-By": "Express",
                       "Access-Control-Allow-Origin": "*"})
        elif p == "/main.js":
            self.send(200, JS, "application/javascript")
        elif p == "/redir":
            self.send(302, "", "text/plain", {"Location": "http://8.8.8.8/secret"})
        elif p == "/ftp":
            self.send(200, "files", "text/plain")
        elif p == "/api/Users":
            self.send(200 if authed else 401, "[]" if authed else "{}")
        elif p.startswith("/rest/track-order/"):
            if p == "/rest/track-order/":
                self.unexpected(p)
            else:
                self.send(200, '{"status":"success","data":[]}')      # catch-all: answers anything
        elif p == "/rest/products/search":
            self.send(200, '{"data":[]}')
        elif p.startswith("/rest/basket/"):
            rest = p[len("/rest/basket/"):]
            if not authed:
                self.send(401, "{}")
            elif rest == "7":
                self.send(200, '{"data":{"id":7}}')
            else:
                self.send(403, "{}")
        elif p.startswith(("/rest", "/api")):
            self.unexpected(p)
        else:
            self.send(404, "not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        if urlparse(self.path).path == "/rest/user/login" and body.get("password") == "pw":
            self.send(200, json.dumps({"authentication": {"token": TOKEN}}))
        else:
            self.send(401, "{}")


@pytest.fixture
def lab():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Lab)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % server.server_port
    server.shutdown()


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(sm, "DELAY", 0)


def run(lab, tmp_path, *extra):
    return sm.main([lab, "--delay", "0", "--out", str(tmp_path / "endpoints"),
                    "--findings", str(tmp_path / "surface.json"), *extra])


def test_catch_all_guesses_are_ignored_and_real_ones_kept(lab, tmp_path, monkeypatch):
    monkeypatch.setenv("MAPPER_PASSWORD", "pw")
    result = run(lab, tmp_path, "--email", "lab@test.local")
    paths = {r["path"]: r for r in result["api_endpoints"]}
    assert "/rest/track-order/about" not in paths and result["catch_all_bases"]["/rest/track-order"] >= 3
    assert paths["/rest/products/search"]["source"] == "js-fragment"


def test_post_only_route_is_not_called_not_found(lab, tmp_path):
    rows = {r["path"]: r for r in run(lab, tmp_path)["api_endpoints"]}
    assert rows["/rest/user/login"]["access_anon"] == "no-get-route"


def test_login_hands_over_unlocked_and_id_endpoints(lab, tmp_path, monkeypatch):
    monkeypatch.setenv("MAPPER_PASSWORD", "pw")
    rows = {r["path"]: r for r in run(lab, tmp_path, "--email", "lab@test.local")["api_endpoints"]}
    assert rows["/api/Users"]["change"] == "unlocked-by-login"
    assert rows["/api/Users"]["content_type_auth"].startswith("application/json")
    t = rows["/rest/basket/{id}"]
    assert t["source"] == "js-template" and t["probe_path"] == "/rest/basket/7"
    assert t["change"] == "unlocked-by-login"


def test_findings_follow_the_team_format_and_merge(lab, tmp_path, monkeypatch):
    monkeypatch.setenv("MAPPER_PASSWORD", "pw")
    run(lab, tmp_path, "--email", "lab@test.local")
    findings = json.loads((tmp_path / "surface.json").read_text())
    titles = [f["title"] for f in findings]
    assert "Missing security header: content-security-policy" in titles
    assert "CORS allows any origin" in titles
    assert any(t.startswith("Technology disclosed") for t in titles)
    assert "Cookie without HttpOnly flag" in titles
    assert any("/ftp" in t for t in titles)
    assert not any("strict-transport-security" in t for t in titles)       # plain HTTP: HSTS not expected
    for f in findings:
        assert {"id", "module", "title", "severity", "target", "evidence", "fix"} <= set(f)
        assert f["module"] == "surface" and f["id"].startswith("P1-") and f["severity"] == f["severity"].lower()
    loaded, problems = merge_reports.load_findings(str(tmp_path))
    assert len(loaded) == len(findings) and not [p for p in problems if "surface" in p and "not found" not in p]


def test_endpoint_csv_matches_what_authz_expects(lab, tmp_path):
    run(lab, tmp_path)
    header = (tmp_path / "endpoints.csv").read_text().splitlines()[0].split(",")
    assert header[:9] == ["path", "method", "source", "status_anon", "access_anon",
                          "status_auth", "access_auth", "change", "content_type"]


def test_redirect_out_of_scope_is_blocked(lab):
    session = requests.Session()
    sm.STATS.clear()
    assert sm.fetch(session, lab + "/redir") is None
    assert sm.STATS["blocked_out_of_scope"] == 1


def test_public_target_is_refused():
    with pytest.raises(SystemExit):
        sm.check_scope("http://8.8.8.8/")


def test_creds_option_warns(monkeypatch, capsys):
    class A:
        creds, email = "me@x.y:secret", None
    assert sm.resolve_credentials(A) == ("me@x.y", "secret")
    assert "shell history" in capsys.readouterr().err


def test_import_openapi_postman_har(tmp_path):
    import json
    from importers import read_endpoints

    def run(doc):
        f = tmp_path / "f.json"
        f.write_text(json.dumps(doc))
        return read_endpoints(str(f), "127.0.0.1:3001")

    assert run({"servers": [{"url": "/api"}], "paths": {"/u/{id}": {"get": {}, "parameters": []}}}) == (
        "openapi", [("GET", "/api/u/{id}")])
    assert run({"item": [{"item": [{"request": {"method": "POST", "url": {"raw": "{{base}}/u/:id?t=1"}}}]}]}) == (
        "postman", [("POST", "/u/{id}")])
    entry = lambda url: {"request": {"method": "GET", "url": url}}
    har = {"log": {"entries": [entry("http://127.0.0.1:3001/a?token=s"), entry("http://other.test/b")]}}
    assert run(har) == ("har", [("GET", "/a")])


def test_openapi_resolves_local_path_item_and_operation_refs(tmp_path):
    import json
    from importers import read_endpoints

    spec = {
        "paths": {
            "/pets": {"$ref": "#/components/pathItems/Pets"},
            "/health": {"get": {"$ref": "#/components/operations/Health"}},
        },
        "components": {
            "pathItems": {"Pets": {"get": {}}},
            "operations": {"Health": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    path = tmp_path / "openapi.json"
    path.write_text(json.dumps(spec))

    assert read_endpoints(str(path), "localhost") == (
        "openapi", [("GET", "/health"), ("GET", "/pets")])


def test_openapi_rejects_external_and_unresolved_refs(tmp_path):
    import json
    from importers import read_endpoints

    path = tmp_path / "openapi.json"
    for ref, message in (("other.yaml#/paths/~1pets", "Only local"),
                         ("#/components/pathItems/Missing", "Unresolved")):
        path.write_text(json.dumps({"paths": {"/pets": {"$ref": ref}}}))
        with pytest.raises(ValueError, match=message):
            read_endpoints(str(path), "localhost")


def test_plain_http_is_reported():
    from tls_check import check_tls
    assert check_tls("http://127.0.0.1:1/")[0][0] == "Site served over plain HTTP"
