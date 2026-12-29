# Findings format (the contract between the three modules)

Every module writes **one JSON file** into `report/`. The file is a list of findings, or an object with a `findings` list
(extra keys such as `test_summary` are allowed and ignored):

| Module | Owner | Output file | Id prefix |
|---|---|---|---|
| `surface` | Person 1 | `report/surface.json` | `P1-` |
| `authz` | Person 2 | `report/authz.json` | `P2-` |
| `supply` | Person 3 | `report/supply.json` | `P3-` |

## Required fields

| Field | Type | Rule |
|---|---|---|
| `id` | string | Prefix + three digits, for example `P2-007`. Unique within the file. |
| `module` | string | Exactly `surface`, `authz` or `supply`. |
| `title` | string | One short line saying what is wrong. |
| `severity` | string | `low`, `medium`, `high` or `critical`, in lowercase (`info` only for observations that are not problems). |
| `target` | string | What was tested: a URL and method, a package, or an extension path. |
| `evidence` | string or object | Proof, as text or a small JSON object. **Hide passwords, tokens and cookies** (replace with `[REDACTED]`). |
| `fix` | string | What the owner should do. |

## Optional fields

`category` (string) and `points` (integer) may be added by a module. Other modules must ignore fields they do not know.

## Endpoint inventory (Jyoti to Akhand)

The mapper's endpoint list is **not** a findings file. It is a separate hand-over, so the names must not clash:

| File | Written by | Read by |
|---|---|---|
| `report/endpoints.json` (and `report/endpoints.csv`) | `surface/` | `authz/` (`inventory_path` in its config) |
| `report/surface.json` | `surface/` | the merge script (findings only) |

`endpoints.json` keeps the mapper's current shape: an `api_endpoints` list whose rows have
`path, method, source, status_anon, access_anon, status_auth, access_auth, change, content_type`.

## Example

```json
[
  {
    "id": "P2-001",
    "module": "authz",
    "title": "User A can read User B's book secret (BOLA)",
    "severity": "high",
    "target": "GET /books/v1/bookTitle54",
    "evidence": "Logged in as name1, the response contained the secret of a book owned by name2. Token: [REDACTED]",
    "fix": "Check that the book belongs to the logged-in user before returning it."
  }
]
```

## Severity guide

- **critical**: direct takeover or large data exposure
- **high**: another user's data or admin actions reachable
- **medium**: weakens protection or exposes limited data
- **low**: hardening issue

## Rules

1. Only the owner of a module edits its output file. Never edit a teammate's file.
2. Output files are generated, not committed (`report/*.json` is in `.gitignore`). Commit small sample outputs under `docs/samples/` instead.
3. Run `python tools/merge_reports.py` to check your file. It lists any item that breaks this format.
4. Changing this format needs agreement from all three people.
