
import httpx

from authz_tester.client import LabClient


def test_users_have_isolated_cookies_and_tokens():
    observed = []

    def handler(request):
        if request.url.path == "/login":
            username = request.read().decode()

            if "user_a" in username:
                token = "token-a"
                cookie = "session-a"
            else:
                token = "token-b"
                cookie = "session-b"

            return httpx.Response(
                200,
                json={"authentication": {"token": token}},
                headers={"Set-Cookie": f"session={cookie}; Path=/"},
            )

        observed.append({
            "path": request.url.path,
            "cookie": request.headers.get("cookie", ""),
            "authorization": request.headers.get("authorization", ""),
        })

        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)

    config = {
        "base_url": "http://test.local",
        "timeout_seconds": 5,
        "login": {
            "path": "/login",
            "method": "POST",
            "username_field": "username",
            "password_field": "password",
            "token_json_path": "authentication.token",
            "auth_header": "Authorization",
            "auth_scheme": "Bearer",
        },
    }

    api = LabClient(config, transport=transport)

    try:
        token_a = api.login({
            "username": "user_a",
            "password": "password_a",
        })

        token_b = api.login({
            "username": "user_b",
            "password": "password_b",
        })

        assert token_a == "token-a"
        assert token_b == "token-b"

        api.request("GET", "/private", token_a)
        api.request("GET", "/private", token_b)
        api.request("GET", "/public")

        assert "session-a" in observed[0]["cookie"]
        assert "session-b" not in observed[0]["cookie"]
        assert observed[0]["authorization"] == "Bearer token-a"

        assert "session-b" in observed[1]["cookie"]
        assert "session-a" not in observed[1]["cookie"]
        assert observed[1]["authorization"] == "Bearer token-b"

        assert observed[2]["cookie"] == ""
        assert observed[2]["authorization"] == ""

    finally:
        api.close()


def test_unknown_token_is_rejected_instead_of_falling_back_to_anonymous():
    config = {
        "base_url": "http://test.local",
        "login": {
            "username_field": "username",
            "password_field": "password",
            "token_json_path": "authentication.token",
        },
    }
    api = LabClient(config, transport=httpx.MockTransport(lambda request: httpx.Response(200)))
    try:
        import pytest
        with pytest.raises(ValueError, match="Unknown authentication token"):
            api.request("GET", "/private", "not-registered")
    finally:
        api.close()


def test_untrusted_token_is_sent_without_an_authenticated_cookie_session():
    observed = []
    transport = httpx.MockTransport(lambda request: (observed.append(request) or httpx.Response(401)))
    config = {
        "base_url": "http://test.local",
        "login": {"auth_header": "Authorization", "auth_scheme": "Bearer"},
    }
    api = LabClient(config, transport=transport)
    try:
        response = api.request_untrusted_token("GET", "/private", "malformed-token")
        assert response.status_code == 401
        assert observed[0].headers["authorization"] == "Bearer malformed-token"
    finally:
        api.close()
