
"""Combine the three modules' findings into CSV and explanatory PDF reports.

Reads report/surface.json, report/authz.json and report/supply.json.
Validates findings, promotes confirmed SSRF evidence, removes duplicates,
and writes report/combined.csv and report/combined.pdf. Module JSON files
remain internal pipeline inputs.
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import os
import sys
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

REQUIRED = ("id", "module", "title", "severity", "target", "evidence", "fix")
SOURCES = ("surface", "authz", "supply")

RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

COLORS = {
    "critical": "#7f1d1d",
    "high": "#dc2626",
    "medium": "#d97706",
    "low": "#16a34a",
    "info": "#6b7280",
}


def load_findings(directory: str):
    findings = []
    problems = []

    for name in SOURCES:
        path = os.path.join(directory, name + ".json")

        if not os.path.exists(path):
            problems.append(f"{name}.json not found (skipped)")
            continue

        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            problems.append(f"{name}.json could not be loaded: {exc}")
            continue

        if isinstance(data, dict) and isinstance(data.get("findings"), list):
            data = data["findings"]

        if not isinstance(data, list):
            problems.append(
                f"{name}.json must contain a list of findings "
                "or an object with a 'findings' list"
            )
            continue

        for index, item in enumerate(data):
            if not isinstance(item, dict):
                problems.append(
                    f"{name}.json item {index} is not a finding object"
                )
                continue

            missing = [key for key in REQUIRED if key not in item]

            if missing:
                problems.append(
                    f"{name}.json item {index} is missing: "
                    + ", ".join(missing)
                )
                continue

            severity = str(item["severity"]).lower()

            if severity not in RANK:
                problems.append(
                    f"{name}.json item {index} has unknown severity "
                    f"{item['severity']!r}"
                )
                continue

            finding = dict(item)
            finding["severity"] = severity
            findings.append(finding)

    return findings, problems


def load_authz_details(directory: str) -> dict:
    """Load authorization test results and SSRF validation evidence."""

    path = os.path.join(directory, "authz.json")

    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}

    if not isinstance(data, dict):
        return {}

    return {
        key: data[key]
        for key in ("test_summary", "ssrf_indicators")
        if key in data
    }


def promote_confirmed_ssrf(findings: list, details: dict) -> None:
    """Convert confirmed SSRF indicators into standard AuthZ findings."""

    indicators = details.get("ssrf_indicators", [])

    if not isinstance(indicators, list):
        return

    for indicator in indicators:
        if not isinstance(indicator, dict):
            continue

        if indicator.get("classification") != "confirmed":
            continue

        title = indicator.get(
            "title",
            "Confirmed Server-Side Request Forgery",
        )
        target = indicator.get(
            "path",
            indicator.get("endpoint", ""),
        )

        # Avoid adding an existing equivalent finding.
        already_exists = any(
            finding.get("module") == "authz"
            and finding.get("title") == title
            and finding.get("target") == target
            for finding in findings
        )

        if already_exists:
            continue

        evidence = indicator.get("evidence", {})

        if not isinstance(evidence, dict):
            evidence = {"details": evidence}

        findings.append({
            "id": "P2-SSRF-001",
            "module": "authz",
            "title": title,
            "severity": str(
                indicator.get("severity", "high")
            ).lower(),
            "target": target,
            "evidence": evidence,
            "fix": (
                "Apply strict URL allowlisting, reject private and "
                "loopback IP addresses, validate DNS resolution, and "
                "restrict outbound network access."
            ),
            "cwe": indicator.get("cwe", "CWE-918"),
            "confidence": indicator.get("confidence", "high"),
        })


def render_details(details: dict) -> str:
    e = html.escape
    output = ""

    test_summary = details.get("test_summary", {})
    tests = (
        test_summary.get("tests", [])
        if isinstance(test_summary, dict)
        else []
    )

    if "test_summary" in details:
        rows = "".join(
            "<tr>"
            + "".join(
                "<td>%s</td>" % e(str(test.get(key, "")))
                for key in ("module", "test", "status", "detail")
            )
            + "</tr>"
            for test in tests
            if isinstance(test, dict)
        )

        output += (
            f"<h2>Authorization tests run: {len(tests)}</h2>"
            "<table>"
            "<tr><th>Check</th><th>Test</th>"
            "<th>Status</th><th>Detail</th></tr>"
            f"{rows}</table>"
        )

    indicators = details.get("ssrf_indicators", [])

    if isinstance(indicators, list) and indicators:
        output += "<h2>SSRF validation evidence</h2><ul>"

        for indicator in indicators:
            if not isinstance(indicator, dict):
                continue

            classification = indicator.get(
                "classification", "unknown"
            )
            method = indicator.get("method", "")
            path = indicator.get("path", "")
            reason = indicator.get("reason", "")

            output += (
                "<li><b>%s</b> %s %s — %s</li>"
                % (
                    e(str(classification).upper()),
                    e(str(method)),
                    e(str(path)),
                    e(str(reason)),
                )
            )

        output += "</ul>"

    return output


def merge(findings: list) -> list:
    """Remove duplicate findings and sort by severity."""

    seen = set()
    output = []

    for finding in findings:
        key = (
            finding["module"],
            finding["title"],
            finding["target"],
        )

        if key not in seen:
            seen.add(key)
            output.append(finding)

    output.sort(
        key=lambda finding: (
            -RANK[finding["severity"]],
            finding["module"],
            finding["id"],
        )
    )

    return output


def summarize(findings: list) -> dict:
    """Count all findings, including informational findings."""

    return {
        "total": len(findings),
        "by_severity": {
            severity: sum(
                1 for finding in findings
                if finding["severity"] == severity
            )
            for severity in RANK
        },
        "by_module": {
            module: sum(
                1 for finding in findings
                if finding["module"] == module
            )
            for module in SOURCES
        },
    }


def _text(value) -> str:
    if isinstance(value, str):
        return value

    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
    )


CSV_FIELDS = (
    "id",
    "module",
    "severity",
    "title",
    "target",
    "impact",
    "danger",
    "evidence",
    "fix",
    "confidence",
)


def explain_finding(finding: dict) -> tuple[str, str]:
    """Provide plain-language impact context without claiming exploitability."""
    title = str(finding.get("title", "")).lower()
    module = str(finding.get("module", "")).lower()
    target = str(finding.get("target", "")).lower()
    evidence = _text(finding.get("evidence", "")).lower()
    combined = " ".join((title, target, evidence))

    if any(term in combined for term in ("bola", "idor", "cross-user", "cross user")):
        return (
            "Object-level authorization may be missing. A user could access another "
            "user's record by changing an object identifier.",
            "If confirmed with real sensitive records, this can expose or alter other "
            "users' data. The impact depends on the endpoint and permitted operation.",
        )
    if any(term in combined for term in ("bfla", "function-level", "privileged function", "unauthorized")):
        return (
            "The tested identity may be able to use a function that its role should not "
            "be allowed to call.",
            "If the operation is genuinely restricted, unauthorized users could view "
            "privileged data or perform actions beyond their assigned role.",
        )
    if any(term in combined for term in ("ssrf", "server-side request forgery")):
        return (
            "The evidence indicates a server-side request-forgery condition or a "
            "candidate that needs manual verification.",
            "A confirmed issue could let an attacker make the server contact unintended "
            "services. Treat name-based indicators as unconfirmed, not as proof.",
        )
    if any(term in combined for term in ("eval()", "new function", "dynamic code", "remote script")):
        return (
            "The extension change introduces or increases dynamic or remotely sourced "
            "code execution.",
            "If untrusted or compromised code is executed, it may act with the extension's "
            "granted privileges and expose user data or perform actions as the user.",
        )
    if any(term in combined for term in ("permission", "host access", "site access")) and module == "supply":
        return (
            "The newer extension requests additional capabilities or broader site access.",
            "More permissions increase the damage possible if the extension or its update "
            "is compromised. Review whether each added permission is necessary.",
        )
    if any(term in combined for term in ("content-security-policy", "csp", "unsafe-eval")):
        return (
            "The Content Security Policy is missing or weaker than expected, reducing a "
            "browser-enforced layer that can restrict script sources and execution.",
            "A weaker policy can make some script-injection bugs easier to exploit; it "
            "does not by itself prove that script injection is present.",
        )
    if any(term in combined for term in ("vulnerable", "cve-", "ghsa-", "pysec-", "dependency")) or module == "supply" and "affected" in title:
        return (
            "A dependency version is reported as affected by a published security advisory.",
            "If the application uses the affected code path and the advisory's conditions "
            "apply, an attacker may exploit the underlying package flaw. Confirm the "
            "installed version, reachability, and advisory details before prioritizing.",
        )
    if any(term in combined for term in ("obfuscat", "encoded string", "high-entropy")):
        return (
            "The extension contains code patterns that resemble obfuscation or unusually "
            "encoded content.",
            "Obfuscation can make malicious behavior harder to review, but this heuristic "
            "can also flag benign minified code and is not proof of malware.",
        )
    if "cors" in combined:
        return (
            "Cross-origin policy may allow requests from origins that should not receive "
            "the application's responses.",
            "If sensitive responses are accessible with the affected browser credentials, "
            "an untrusted site could potentially read data across origins.",
        )
    if any(term in combined for term in ("cookie", "httponly", "samesite", "secure flag")):
        return (
            "A cookie is missing a recommended browser protection attribute.",
            "Depending on cookie purpose and transport, this can increase exposure to "
            "script access, cross-site request risks, or accidental transmission over "
            "unencrypted connections.",
        )
    if any(term in combined for term in ("security header", "hsts", "frame", "nosniff", "technology disclosed")):
        return (
            "A recommended browser security control is absent or implementation details "
            "are disclosed.",
            "This can reduce defense in depth or make attacks easier to stage, but usually "
            "does not establish an exploitable vulnerability on its own.",
        )
    if any(term in combined for term in ("exposed", "admin", "debug", "documentation")):
        return (
            "A potentially sensitive endpoint or documentation page appears reachable.",
            "If it reveals privileged information or functionality, it may help an attacker "
            "understand or access the application. Verify the response and intended access policy.",
        )
    if any(term in combined for term in ("tls", "certificate", "plain http", "http only")):
        return (
            "The transport configuration may not provide the expected confidentiality or "
            "server-identity checks.",
            "Network observers or an active intermediary could potentially read or alter "
            "traffic, depending on the affected configuration and deployment.",
        )

    return (
        f"The {module or 'assessment'} module recorded a condition that may weaken "
        "security for this target.",
        "The practical impact depends on the evidence, deployment, and whether the "
        "affected behavior is reachable. Review the evidence and validate in an authorized environment.",
    )


def _csv_safe(value) -> str:
    """Prevent spreadsheet applications from evaluating untrusted report cells."""
    text = _text(value)
    if text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def write_csv(path: str, findings: list) -> None:
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for finding in findings:
            impact, danger = explain_finding(finding)
            row = {
                **finding,
                "impact": impact,
                "danger": danger,
                "evidence": _text(finding.get("evidence", "")),
                "confidence": finding.get("confidence", "not specified"),
            }
            writer.writerow({key: _csv_safe(row.get(key, "")) for key in CSV_FIELDS})


def _pdf_text(value) -> str:
    text = _text(value).encode("cp1252", "replace").decode("cp1252")
    return escape(text).replace("\n", "<br/>")


def write_pdf(path: str, findings: list, summary: dict, problems: list, details: dict) -> None:
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#0b1f3a"),
        spaceAfter=12,
    ))
    styles.add(ParagraphStyle(
        name="FindingTitle",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#0b1f3a"),
        spaceBefore=14,
        spaceAfter=6,
    ))
    styles.add(ParagraphStyle(
        name="FindingBody",
        parent=styles["BodyText"],
        leading=14,
        spaceAfter=6,
    ))
    document = SimpleDocTemplate(
        path,
        pagesize=letter,
        rightMargin=0.65 * inch,
        leftMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title="CIIScope Security Findings and Impact",
        author="CIIScope",
    )
    story = [
        Paragraph("CIIScope Security Assessment", styles["ReportTitle"]),
        Paragraph(
            "Generated: %s UTC" % datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"),
            styles["BodyText"],
        ),
        Spacer(1, 10),
        Paragraph(
            "<b>%d findings</b> — %s" % (
                summary["total"],
                ", ".join("%s: %d" % (key.title(), value)
                          for key, value in summary["by_severity"].items()),
            ),
            styles["BodyText"],
        ),
        Spacer(1, 8),
        Paragraph(
            "Interpretation: findings are tool-generated observations, not proof that "
            "a system is exploitable. Validate the evidence and severity in the "
            "authorized test environment. Dependency impact depends on whether affected "
            "code paths are used.",
            styles["FindingBody"],
        ),
    ]

    module_data = [["Module", "Findings"]]
    module_data.extend(
        [module.title(), str(count)]
        for module, count in summary["by_module"].items()
    )
    module_table = Table(module_data, colWidths=[2.5 * inch, 1.0 * inch], repeatRows=1)
    module_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b1f3a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 6),
        ("ALIGN", (1, 0), (1, -1), "CENTER"),
    ]))
    story.extend([module_table, Spacer(1, 12)])

    if problems:
        story.append(Paragraph("Report notes", styles["Heading2"]))
        for problem in problems:
            story.append(Paragraph("• " + _pdf_text(problem), styles["FindingBody"]))

    for index, finding in enumerate(findings, 1):
        impact, danger = explain_finding(finding)
        story.append(Paragraph(
            "%d. [%s] %s" % (
                index,
                _pdf_text(str(finding.get("severity", "info")).upper()),
                _pdf_text(finding.get("title", "Untitled finding")),
            ),
            styles["FindingTitle"],
        ))
        story.append(Paragraph(
            "<b>ID:</b> %s &nbsp;&nbsp; <b>Module:</b> %s &nbsp;&nbsp; <b>Target:</b> %s"
            % (
                _pdf_text(finding.get("id", "")),
                _pdf_text(finding.get("module", "")),
                _pdf_text(finding.get("target", "")),
            ),
            styles["FindingBody"],
        ))
        story.append(Paragraph("<b>What this means:</b> " + _pdf_text(impact), styles["FindingBody"]))
        story.append(Paragraph("<b>Why it could be dangerous:</b> " + _pdf_text(danger), styles["FindingBody"]))
        story.append(Paragraph("<b>Evidence:</b> " + _pdf_text(finding.get("evidence", "")), styles["FindingBody"]))
        story.append(Paragraph("<b>Recommended fix:</b> " + _pdf_text(finding.get("fix", "")), styles["FindingBody"]))
        confidence = finding.get("confidence")
        if confidence:
            story.append(Paragraph("<b>Confidence:</b> " + _pdf_text(confidence), styles["FindingBody"]))

    tests = details.get("test_summary", {})
    test_rows = tests.get("tests", []) if isinstance(tests, dict) else []
    if test_rows:
        story.append(PageBreak())
        story.append(Paragraph("Authorization test results", styles["Heading1"]))
        for test in test_rows:
            if isinstance(test, dict):
                story.append(Paragraph(
                    "<b>%s — %s:</b> %s. %s" % (
                        _pdf_text(test.get("module", "")),
                        _pdf_text(test.get("test", "")),
                        _pdf_text(test.get("status", "")),
                        _pdf_text(test.get("detail", "")),
                    ),
                    styles["FindingBody"],
                ))

    indicators = details.get("ssrf_indicators", [])
    if isinstance(indicators, list) and indicators:
        story.append(Paragraph("Unconfirmed SSRF indicators", styles["Heading1"]))
        story.append(Paragraph(
            "These are candidate endpoint-name indicators, not confirmed vulnerabilities.",
            styles["FindingBody"],
        ))
        for indicator in indicators:
            if isinstance(indicator, dict):
                story.append(Paragraph(
                    "%s %s — %s" % (
                        _pdf_text(indicator.get("method", "")),
                        _pdf_text(indicator.get("path", "")),
                        _pdf_text(indicator.get("reason", "")),
                    ),
                    styles["FindingBody"],
                ))

    document.build(story)


def render_html(
    findings: list,
    summary: dict,
    problems: list,
    details: dict = None,
) -> str:
    e = html.escape
    rows = []

    for finding in findings:
        rows.append(
            "<tr>"
            f"<td>{e(str(finding['id']))}</td>"
            f"<td>{e(str(finding['module']))}</td>"
            f"<td><b style='color:{COLORS[finding['severity']]}'"
            f">{e(finding['severity'].upper())}</b></td>"
            f"<td>{e(str(finding['title']))}</td>"
            f"<td>{e(str(finding['target']))}</td>"
            f"<td>{e(_text(finding['evidence']))}</td>"
            f"<td>{e(str(finding['fix']))}</td>"
            "</tr>"
        )

    severity_summary = " &middot; ".join(
        f"{e(severity)}: {count}"
        for severity, count in summary["by_severity"].items()
    )

    module_summary = " &middot; ".join(
        f"{e(module)}: {count}"
        for module, count in summary["by_module"].items()
    )

    notes = "".join(
        f"<li>{e(problem)}</li>"
        for problem in problems
    )

    notes_html = (
        f"<h3>Notes</h3><ul>{notes}</ul>"
        if notes
        else ""
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CIIScope - Combined Findings</title>
<style>
body {{
    font-family: Calibri, Arial, sans-serif;
    margin: 2rem;
    color: #1f2937;
}}
table {{
    border-collapse: collapse;
    width: 100%;
    margin-top: 1rem;
}}
td, th {{
    border: 1px solid #d8dee6;
    padding: 6px 8px;
    vertical-align: top;
    font-size: 14px;
}}
th {{
    background: #0b1f3a;
    color: #fff;
    text-align: left;
}}
h1 {{
    color: #0b1f3a;
}}
</style>
</head>
<body>
<h1>CIIScope - Combined Findings</h1>
<p>{summary["total"]} findings. {severity_summary}</p>
<p><b>By module:</b> {module_summary}</p>
{notes_html}
<table>
<tr>
<th>ID</th>
<th>Module</th>
<th>Severity</th>
<th>Title</th>
<th>Target</th>
<th>Evidence</th>
<th>Fix</th>
</tr>
{"".join(rows)}
</table>
{render_details(details or {})}
</body>
</html>"""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Merge surface, authz and supply findings"
    )

    parser.add_argument(
        "--dir",
        default="report",
        help="Folder containing the three input files",
    )

    parser.add_argument(
        "--out",
        default=None,
        help="Output folder (defaults to --dir)",
    )

    args = parser.parse_args(argv)
    output_dir = args.out or args.dir

    findings, problems = load_findings(args.dir)
    details = load_authz_details(args.dir)

    # Promote confirmed SSRF evidence before deduplication and summary.
    promote_confirmed_ssrf(findings, details)

    merged = merge(findings)
    summary = summarize(merged)

    os.makedirs(output_dir, exist_ok=True)

    csv_path = os.path.join(output_dir, "combined.csv")
    pdf_path = os.path.join(output_dir, "combined.pdf")
    for stale_name in ("combined.json", "combined.html"):
        stale_path = os.path.join(output_dir, stale_name)
        if os.path.exists(stale_path):
            os.remove(stale_path)
    write_csv(csv_path, merged)
    write_pdf(pdf_path, merged, summary, problems, details)

    print(
        f"Merged {summary['total']} finding(s): "
        f"{summary['by_severity']}"
    )

    print(f"By module: {summary['by_module']}")

    for problem in problems:
        print(f"  note: {problem}")

    print(f"Saved {csv_path} and {pdf_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
