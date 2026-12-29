import httpx


def extract_json_path(data, dotted_path):
    value = data
    for key in dotted_path.split("."):
        if not isinstance(value, dict) or key not in value:
            raise ValueError("Configured token field missing")
        value = value[key]
    if not isinstance(value, str) or not value:
        raise ValueError("Configured token field is not a non-empty string")
    return value


class LabClient:
    """HTTP client with an isolated cookie jar for each authenticated identity."""

    def __init__(self, config, transport=None):
        self.config = config
        self._transport = transport
        self._clients = {}
        self._token_clients = {}
        self.client = self._new_client()

    def _new_client(self):
        return httpx.Client(
            base_url=self.config["base_url"].rstrip("/") + "/",
            timeout=httpx.Timeout(self.config.get("timeout_seconds", 10)),
            follow_redirects=False,
            headers={"User-Agent": "NCIIPC-AuthZ-Assessment/1.0"},
            transport=self._transport,
        )

    def login(self, user):
        session = self._new_client()
        settings = self.config["login"]
        payload = {
            settings["username_field"]: user["username"],
            settings["password_field"]: user["password"],
        }
        try:
            response = session.request(
                settings.get("method", "POST"),
                settings["path"].lstrip("/"),
                json=payload,
            )
            response.raise_for_status()
            token = extract_json_path(response.json(), settings["token_json_path"])
            if token in self._token_clients:
                raise ValueError("Duplicate authentication token returned for multiple identities")
            self._clients[id(session)] = session
            self._token_clients[token] = session
            return token
        except Exception:
            session.close()
            raise

    def request_untrusted_token(self, method, path, token, headers=None):
        """Send an intentionally invalid/expired token without an authenticated cookie jar."""
        request_headers = dict(headers or {})
        settings = self.config["login"]
        scheme = settings.get("auth_scheme", "Bearer")
        header_name = settings.get("auth_header", "Authorization")
        request_headers[header_name] = f"{scheme} {token}".strip() if scheme else token
        return self.client.request(method.upper(), path.lstrip("/"), headers=request_headers)

    def request(self, method, path, token=None, headers=None):
        request_headers = dict(headers or {})
        if token is None:
            session = self.client
        else:
            session = self._token_clients.get(token)
            if session is None:
                raise ValueError("Unknown authentication token; authenticate this identity first")
            settings = self.config["login"]
            scheme = settings.get("auth_scheme", "Bearer")
            header_name = settings.get("auth_header", "Authorization")
            request_headers[header_name] = f"{scheme} {token}".strip() if scheme else token
        return session.request(method.upper(), path.lstrip("/"), headers=request_headers)

    def close(self):
        self.client.close()
        for session in self._clients.values():
            session.close()
        self._clients.clear()
        self._token_clients.clear()
