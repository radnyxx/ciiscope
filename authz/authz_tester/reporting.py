import json
from pathlib import Path


def _normalise(findings):
    """Make findings match docs/FINDINGS_FORMAT.md: P2-### ids, module 'authz', lowercase severity."""
    out = []
    for i, f in enumerate(findings, 1):
        g = dict(f)
        g["test_id"] = g.get("id")          # keep the original test id (for example BOLA-001)
        g["id"] = "P2-%03d" % i
        g["module"] = "authz"
        g["severity"] = str(g.get("severity", "")).lower()
        out.append(g)
    return out


def write_report(findings, summary, indicators, output="report/authz.json"):
    p = Path(output)
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = {"findings": _normalise(findings), "test_summary": summary, "ssrf_indicators": indicators}
    p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return p
