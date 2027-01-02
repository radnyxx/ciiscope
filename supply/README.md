# Supply chain and extension analysis (Person 3 module)

Part (c) of NCIIPC PS 3. Use it only on lab applications and test extensions you control.

## What it does

| Check | How |
|---|---|
| Vulnerable dependencies | SBOM (Syft) + known-flaw lookup (osv-scanner, or the OSV web API as fallback) |
| Extension permission creep | New API permissions, site access, content-script matches, exposed resources |
| Weakened CSP | New risky sources (`unsafe-eval`, remote hosts, `wasm-unsafe-eval`, `data:` ...) |
| Dynamic code | New or increased `eval`, `new Function`, remote script loading, string timers, `executeScript` code |
| Obfuscation | Newly suspicious files (`_0x` names, escape floods, long encoded strings, high-entropy literals) |
| Update source | `update_url` pointing outside the official stores, manifest version downgrade |

## Install

Python 3.10+ only. The extension checks use the standard library, so nothing else is needed.
For dependency scanning, install either of these (official GitHub pages) for best results:
- `osv-scanner`  (reads lockfiles and looks up flaws)
- `syft`         (writes the SBOM; also finds packages in more ecosystems)

Without them, the tool reads `requirements.txt` (pinned `==` lines) and `package-lock.json`
and asks the OSV web API. Only package names and versions are sent to api.osv.dev.

## Run

```
python -m supply scan --ext labs/ext-v1 labs/ext-v2
python -m supply scan --deps labs/vuln-app
python -m supply scan --deps ./some-lab-app --ext old.crx new.crx --sbom report/sbom.json --fail-on 7
```

`--ext` takes OLDEST first. It accepts folders, `.zip`, `.xpi` and `.crx`.
Outputs: `report/supply.json` (list of findings) and `report/supply_summary.json`.

## Finding format (shared with the other modules)

`id, module, title, severity, target, evidence, fix`, plus the optional extras `category` and `points`.
Ids look like `P3-001`; `module` is always `supply`.

## Risk score (extensions)

Points per finding: new high-risk permission 3, medium 2, low 1; every-website access 4;
weaker CSP 3; `eval`/`new Function`/remote code 4; obfuscation 3. Total: 1-3 low, 4-6 medium, 7+ high.

## Combine with the other modules

Each module writes its own file in the shared format: `report/surface.json`, `report/authz.json`, `report/supply.json`.

```
python tools/merge_reports.py            # reads module JSON; writes combined.csv and combined.pdf
```

Missing files are skipped, malformed items are listed under "Notes", duplicates are removed and
findings are sorted by severity. The final CSV contains impact, danger, evidence and remediation
columns. The PDF explains the potential impact of each finding, includes authorization test
results, and distinguishes unconfirmed SSRF indicators from confirmed findings. Module JSON
files remain internal pipeline inputs; the merger removes stale combined JSON/HTML outputs.

## Tests

```
pip install pytest
python -m pytest -q
```

## How it was checked on real files

- 304 real sample extensions (Google's chrome-extensions-samples) all load, and each compared with itself gives 0 findings.
- Against a bare baseline, 2 of 304 benign samples still trigger the obfuscation check (one library file each), so treat it as "review", not proof.
- Real lockfiles parse: Juice Shop `package-lock.json` (1,104 packages) and VAmPI `requirements.txt` (7 pinned).
- Vulnerability lookup was verified on `labs/vuln-app` (19 findings in 3 packages with osv-scanner).

## Limits

- Pattern checks, not a full JavaScript parser. Comments are ignored, but unusual code (for example regex literals
  containing quotes) can still cause false alarms, and clever obfuscation can be missed. A flag means "a person should look".
- Only changes between two versions are judged; an extension that was already risky in v1 is not flagged for that.
- Severity of vulnerabilities comes from the advisory (GitHub severity, or CVSS from osv-scanner); if none is
  given it is shown as medium.
- Unpinned dependencies (`flask>=2.0`) cannot be checked without a lockfile.
