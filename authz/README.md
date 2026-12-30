# API Authorization Testing Module

Standalone Python module for authorized local/private API security assessments. It consumes the Attack Surface Mapping (ASM) export (`surface.json` or `surface.csv`) and writes a normalized JSON report for the central integration engine.

## Scope and honest capability statement

- **BOLA:** configurable, non-destructive GET/HEAD checks with a mandatory owner baseline and structured JSON evidence matchers. No test cases are enabled by default because ASM endpoint discovery does not establish object ownership.
- **BFLA:** configurable role/status checks. A non-privileged 2xx response is only a finding when an explicit JSON operation-evidence matcher also matches.
- **Session security:** missing, malformed, optional invalid and optional expired token checks. Invalid/expired cases are skipped unless controlled values are supplied.
- **SSRF:** passive endpoint-name indicators only. They are not proof of SSRF and no callback payloads or requests are made.
- **Reporting:** preserves the existing `findings`, `test_summary`, and `ssrf_indicators` JSON keys for integration compatibility.

Unit tests use mocks. Passing unit tests do not establish that a target is vulnerable or that live integration has been completed.

## Requirements and setup

Python 3.10+ recommended.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item config.example.yaml config.yaml
```

Edit `config.yaml` locally. Keep credentials out of source control and shared archives. Enable only disposable lab identities. The default target is `http://127.0.0.1:3001`.

Run:

```powershell
python main.py --help
# or
python main.py --config config.yaml
```

## Input contract (ASM)

Set `inventory_path` to Jyoti's exported JSON or CSV. JSON expects an `api_endpoints` array. CSV expects columns:

`path,method,source,status_anon,access_anon,status_auth,access_auth,change,content_type`

The importer retains paths and discovery metadata and reports invalid rows. Inventory entries are candidate endpoints, not vulnerability findings.

## BOLA configuration

A BOLA case must have:

- `owner`: identity expected to own the object;
- `actor`: a different authenticated identity;
- `object_id` and `path` containing `{object_id}`;
- `owner_evidence_match`: JSON dotted-path values proving the owner baseline response identifies the expected object/owner;
- `evidence_match`: JSON dotted-path values proving the cross-user response exposed that same foreign object.

Example only; replace endpoint, IDs, and values with evidence verified in your own lab:

```yaml
tests:
  bola:
    - id: BOLA-001
      title: Cross-user basket read
      owner: user_b
      actor: user_a
      object_id: 6
      path: /rest/basket/{object_id}
      method: GET
      owner_evidence_match:
        data.id: 6
        data.UserId: 26
      evidence_match:
        data.id: 6
        data.UserId: 26
```

The scanner first requests the object as `owner`. If that baseline fails or its structured matcher does not match, it stops and marks the test inconclusive. Only then does it issue the same read request as `actor`. A confirmed match creates a High finding. A 2xx response without matching evidence is inconclusive. A configured 401/403/404 is passed. This is a read-only runner; other methods are skipped.

**Important:** `UserId: 26` is merely an example from a previously observed lab response. Re-verify ownership and IDs on every fresh test run. Do not assume a basket ID belongs to a particular account.

## BFLA configuration

Each case specifies `actor`, `path`, `permitted_roles`, `expected_denied_statuses`, and `expected_allowed_statuses`. For an unprivileged actor, an expected denial is passed. An expected success status is only classified as a finding if `success_evidence_match` matches structured JSON fields demonstrating the privileged operation. Without that evidence, it is inconclusive.

Non-read methods are skipped unless both `disposable_resource: true` and `safety.allow_destructive: true` are set. Use disposable resources only in an explicitly authorized lab.

### Read-only Juice Shop demonstration

Register a disposable customer account in the currently running local Juice Shop. In
`authz/config.yaml`, enable `user_b` and enter that account's email and password. Keep
credentials in this ignored local file; do not commit it. Add this case under `tests.bfla`:

```yaml
  bfla:
    - id: BFLA-JS-Users-list
      title: Customer can read the user list
      actor: user_b
      path: /api/Users
      method: GET
      permitted_roles: [admin]
      expected_denied_statuses: [401, 403, 404]
      expected_allowed_statuses: [200]
      success_evidence_match:
        data.0.id: 1
```

This case is for the deliberately vulnerable, local Juice Shop demonstration only. It
checks whether a customer can read the seeded user list and confirms the response contains
the first record's ID. Run `python tools/run_all.py http://127.0.0.1:3001`, then inspect
`report/authz.json` → `test_summary.tests`: `failed` means the configured unauthorized
access was confirmed, while `passed` means the endpoint denied the request. The seeded
record may differ in another lab or Juice Shop setup; verify the response evidence before
reusing or adapting this case.

## Session checks

Configure `tests.session.protected_path`. The checker sends a missing token and a malformed token. It can also send controlled `invalid_token` and `expired_token` values. These latter tests remain skipped when no values are configured. Juice Shop's observed anonymous response for `/rest/user/whoami` can be represented by `expected_anonymous_empty_paths: [user]`.

## Output contract

Default output: `report/authz.json`.

```json
{
  "findings": [],
  "test_summary": {
    "total": 0,
    "passed": 0,
    "failed": 0,
    "inconclusive": 0,
    "skipped": 0,
    "error": 0,
    "tests": []
  },
  "ssrf_indicators": []
}
```

Each finding has `id`, `module`, `title`, `severity`, `target`, `evidence`, and `fix`. The central integration engine should consume this JSON contract rather than importing internal implementation modules.

## Tests

```powershell
python -m pytest -q
```

The test suite is offline/mock-based and does not need Juice Shop. For a live test, use only a local/private lab for which you have authorization. A report with zero findings means only that configured tests did not confirm a finding; it does not mean the target is secure.

## Safety and credential handling

- The config loader permits loopback/private targets or explicitly allowed hosts and restricts plain HTTP to local/private targets.
- Each successful login gets a separate HTTPX client and cookie jar.
- Unknown tokens are rejected instead of silently falling back to the anonymous session.
- Intentionally malformed/invalid/expired token checks use the anonymous client with only the supplied test Authorization header.
- Required identities for configured BOLA/BFLA tests must authenticate; otherwise the run stops before producing a misleading assessment.
- Never commit or distribute `config.yaml`, credentials, cookies, JWTs, or live reports containing sensitive information.
