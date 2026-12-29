"""Read endpoints from OpenAPI/Swagger, Postman collection and HAR files.

Only the method and path are kept. Query strings, headers and bodies are dropped, so
tokens in a traffic capture never reach the report. Hosts in the files are not contacted.
"""
import json
import re
from pathlib import Path
from urllib.parse import urlparse

METHODS = ("get", "head", "options", "post", "put", "patch", "delete")
STATIC = re.compile(r"\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map)$", re.I)


def _load(path):
    text = Path(path).read_text(encoding="utf-8-sig")
    try:
        return json.loads(text)
    except ValueError:
        import yaml                      # only needed for YAML specs
        return yaml.safe_load(text)


def _openapi(doc):
    if not isinstance(doc.get("paths"), dict):
        raise ValueError("OpenAPI 'paths' must be an object")

    prefix = doc.get("basePath", "")
    if doc.get("servers"):
        url = doc["servers"][0].get("url", "")
        prefix = urlparse(url).path if "://" in url else url

    for path, item in doc["paths"].items():
        item = _resolve_ref(doc, item)
        if not isinstance(item, dict):
            raise ValueError("OpenAPI path item %r must be an object" % path)
        for method in item:
            if method.lower() not in METHODS:
                continue
            operation = _resolve_ref(doc, item[method])
            if not isinstance(operation, dict):
                raise ValueError("OpenAPI operation %s %s must be an object" % (method, path))
            yield method, prefix.rstrip("/") + path


def _resolve_ref(doc, value, trail=()):
    if not isinstance(value, dict) or "$ref" not in value:
        return value

    ref = value["$ref"]
    if not isinstance(ref, str) or not ref.startswith("#/"):
        raise ValueError("Only local OpenAPI $ref values are supported: %r" % ref)
    if ref in trail:
        raise ValueError("Cyclic OpenAPI $ref: %s" % ref)

    target = doc
    try:
        for token in ref[2:].split("/"):
            token = token.replace("~1", "/").replace("~0", "~")
            target = target[int(token)] if isinstance(target, list) else target[token]
    except (IndexError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("Unresolved OpenAPI $ref: %s" % ref) from exc

    if not isinstance(target, dict):
        raise ValueError("OpenAPI path/operation $ref must resolve to an object: %s" % ref)

    resolved = dict(target)
    resolved.update((key, child) for key, child in value.items() if key != "$ref")
    return _resolve_ref(doc, resolved, trail + (ref,))


def _postman(items):
    for item in items:
        if "item" in item:
            yield from _postman(item["item"])
        req = item.get("request")
        if not isinstance(req, dict):
            continue
        url = req.get("url", "")
        raw = url.get("raw", "") if isinstance(url, dict) else url
        raw = re.sub(r"^(\{\{[^}]+\}\}|[a-z]+://[^/]+)", "", raw)      # drop {{baseUrl}} or host
        path = re.sub(r"\{\{[^}]+\}\}|(?<=/):[A-Za-z_]+", "{id}", raw.split("?")[0].split("#")[0])
        yield req.get("method", "GET"), "/" + path.lstrip("/")


def _har(doc, target_host):
    for entry in doc["log"]["entries"]:
        url = urlparse(entry["request"]["url"])
        if url.netloc == target_host and not STATIC.search(url.path):
            yield entry["request"]["method"], url.path or "/"


def read_endpoints(path, target_host):
    """Return (source, [(METHOD, path), ...]). Raises ValueError for unknown formats."""
    doc = _load(path)
    if isinstance(doc, dict) and "paths" in doc:
        source, found = "openapi", _openapi(doc)
    elif isinstance(doc, dict) and "item" in doc:
        source, found = "postman", _postman(doc["item"])
    elif isinstance(doc, dict) and "log" in doc:
        source, found = "har", _har(doc, target_host)
    else:
        raise ValueError("%s is not an OpenAPI, Postman or HAR file" % path)
    return source, sorted({(m.upper(), p) for m, p in found})
