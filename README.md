# CIIScope

Attack-surface mapping, API authorization testing and supply-chain risk analysis for CII web portals.

Built for the NCIIPC Winter Internship and validated only against
deliberately vulnerable lab applications.

> **Use only on lab applications you own or are explicitly authorised to test.**

## Modules

| Module | What it does | Owner | Output |
|---|---|---|---|
| `surface/` | Maps endpoints from the app's JavaScript, specs and traffic; checks headers, cookies, CORS and TLS | Jyoti | `report/surface.json` |
| `authz/` | Tests access control (BOLA/IDOR, privilege escalation, sessions, SSRF indicators) | Akhand | `report/authz.json` |
| `supply/` | Scans dependencies for known flaws and compares extension versions for security regressions | Rajasi | `report/supply.json` |

All modules write findings in the same format: see [docs/FINDINGS_FORMAT.md](docs/FINDINGS_FORMAT.md).

## Quick start

```
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest -q
```

Start a lab (see [labs/README.md](labs/README.md)), then run everything from the repository root:

```
cp authz/config.example.yaml authz/config.yaml
# Edit base_url to match the lab URL below and configure only disposable lab users/tests.
python tools/run_all.py http://127.0.0.1:3001 --email you@example.com   # writes report/combined.csv and report/combined.pdf
```

The runner stops before scanning if its URL differs from `authz/config.yaml`. Keep that
configuration local; it can contain credentials. The authorization module reports SSRF
endpoint-name indicators only; it does not send callback payloads or confirm SSRF.

The final merged deliverables are `report/combined.csv` and `report/combined.pdf`. The CSV
includes impact, danger, evidence, and remediation columns; the PDF explains each finding,
includes authorization test results, and marks unconfirmed SSRF indicators separately.
Per-module JSON files are internal pipeline inputs and remain available for interoperability.

## Local GUI

Install the runtime dependencies and launch the Streamlit dashboard from the repository root:

```
pip install -r requirements.txt
python -m streamlit run app_fixed.py
```

The dashboard displays the merged CSV findings and lets you download the CSV and explanatory
PDF. It still uses per-module JSON files internally for the authorization test summary and
inter-module pipeline.

## Layout

```
surface/  authz/  supply/    the three modules
tools/                       merge script
labs/                        lab setup notes and sample extensions
tests/                       tests, one file per module
docs/                        findings format, per-module notes, presentation
report/                      generated output (not committed)
```

## Team

surface: Jyoti Rakesh Prasad. authz: Akhand Pratap Singh. supply: Rajasi Rathore.


## Licence

MIT
