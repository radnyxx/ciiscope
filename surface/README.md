# surface/ - attack surface mapper (Jyoti)

Maps the endpoints of a LOCAL lab web app and writes two things:

| File | What | Used by |
|---|---|---|
| `report/endpoints.json` and `report/endpoints.csv` | the endpoint list (anonymous and logged-in view) | `authz/` (`inventory_path`) |
| `report/surface.json` | configuration findings in the team format | `tools/merge_reports.py` |

```
pip install requests beautifulsoup4
python surface/surface_mapper_v2.py http://127.0.0.1:3001
python surface/surface_mapper_v2.py http://127.0.0.1:3001 --email you@example.com   # password from MAPPER_PASSWORD or a prompt
python surface/compare_zap.py zap_urls.txt report/endpoints.csv                     # optional ZAP comparison
```

## Specs and traffic

Add `--spec FILE` (repeatable) for an OpenAPI/Swagger file, a Postman collection or a HAR capture.
Imported GET paths without parameters are probed; the rest are listed as `not-probed`.
OpenAPI local `#/...` references in path items and operations are resolved; external references
are rejected and never fetched.
On HTTPS targets the mapper also checks the certificate and whether TLS 1.0 or 1.1 is accepted.

## Labels used for each endpoint

`public`, `requires-auth`, `exists-other-method`, `no-get-route` (no GET handler; the path may exist for POST or PUT),
`not-found`, `server-error`, `html-fallback`, `other`.

Rows with `source = js-template` are id-based endpoints such as `/rest/basket/{id}`, probed once with your own id.
They are the starting points for the authorization tests.

## Safety

Loopback and private addresses only (every redirect is checked), GET requests only except the one login POST,
and a small delay between requests. Do not put passwords on the command line (`--creds` still works but warns).
