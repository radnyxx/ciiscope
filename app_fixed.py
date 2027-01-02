
from __future__ import annotations

import csv
import json
import os
import subprocess
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parent
REPORT = ROOT / "report"
CONFIG = ROOT / "authz" / "config.yaml"

st.set_page_config(
    page_title="CIIScope | Security Assessment",
    page_icon="🛡️",
    layout="wide",
)

st.markdown("""
<style>
.block-container {
    padding-top: 2rem;
    padding-bottom: 3rem;
    max-width: 1500px;
}
[data-testid="stMetric"] {
    background: #111827;
    border: 1px solid #263244;
    padding: 16px;
    border-radius: 12px;
}
.hero {
    padding: 24px 28px;
    border-radius: 16px;
    background: linear-gradient(120deg,#111827,#172554);
    border: 1px solid #263244;
    margin-bottom: 18px;
}
.hero h1 {
    margin: 0;
    color: #f8fafc;
    font-size: 2.1rem;
}
.hero p {
    color: #cbd5e1;
    margin: .45rem 0 0 0;
}
.small-note {
    color: #94a3b8;
    font-size: .88rem;
}
</style>
<div class="hero">
<h1>CIIScope</h1>
<p>Unified attack-surface mapping, API authorization testing and software supply-chain risk analysis.</p>
</div>
""", unsafe_allow_html=True)


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def findings_from(data):
    if isinstance(data, dict):
        data = data.get("findings", [])
    return data if isinstance(data, list) else []


def load_findings_csv(path: Path):
    try:
        with path.open(encoding="utf-8-sig", newline="") as fh:
            return list(csv.DictReader(fh))
    except (OSError, csv.Error):
        return None


def summarize_findings(findings):
    severities = ("critical", "high", "medium", "low", "info")
    modules = ("surface", "authz", "supply")
    return {
        "total": len(findings),
        "by_severity": {
            severity: sum(
                row.get("severity", "").lower() == severity
                for row in findings
            )
            for severity in severities
        },
        "by_module": {
            module: sum(
                row.get("module", "").lower() == module
                for row in findings
            )
            for module in modules
        },
    }


def run_assessment(target, email, password, uploaded_specs):
    spec_paths = []
    spec_dir = REPORT / "gui_specs"
    spec_dir.mkdir(parents=True, exist_ok=True)

    for index, uploaded in enumerate(uploaded_specs or []):
        safe_name = Path(uploaded.name).name
        destination = spec_dir / f"{index}_{safe_name}"
        destination.write_bytes(uploaded.getbuffer())
        spec_paths.append(destination)

    command = [
        sys.executable,
        "tools/run_all.py",
        target.strip(),
        "--config",
        "authz/config.yaml",
    ]

    if email.strip():
        command += ["--email", email.strip()]

    for path in spec_paths:
        command += ["--spec", str(path.relative_to(ROOT))]

    env = os.environ.copy()

    if email.strip() and password:
        env["MAPPER_PASSWORD"] = password
    else:
        env.pop("MAPPER_PASSWORD", None)

    result = subprocess.run(
        command,
        cwd=ROOT,
        text=True,
        capture_output=True,
        timeout=1800,
        env=env,
    )

    return result, command


with st.sidebar:
    st.header("Assessment setup")
    st.caption(
        "Run only against systems you own or are explicitly authorised to test."
    )

    target = st.text_input(
        "Target URL",
        value="http://127.0.0.1:3001",
        help="The URL must match authz/config.yaml.",
    )

    st.subheader("Surface mapper authentication")

    email = st.text_input(
        "Lab account email",
        value="",
        help="Used for authenticated attack-surface mapping.",
    )

    password = st.text_input(
        "Lab account password",
        value="",
        type="password",
        help="Passed to the mapper through its process environment.",
    )

    uploaded_specs = st.file_uploader(
        "API specs / HAR files (optional)",
        type=["json", "yaml", "yml", "har"],
        accept_multiple_files=True,
    )

    st.divider()
    st.markdown("**Authorization configuration**")

    if CONFIG.exists():
        st.success("authz/config.yaml found")
        st.caption(
            "Authorization module credentials remain in the local config file."
        )
    else:
        st.warning("authz/config.yaml is missing")
        st.code(
            "Copy-Item .\\authz\\config.example.yaml .\\authz\\config.yaml",
            language="powershell",
        )

    run_clicked = st.button(
        "▶ Run full assessment",
        type="primary",
        use_container_width=True,
        disabled=not CONFIG.exists(),
    )


if run_clicked:
    if not target.strip():
        st.error("Enter a target URL first.")

    elif not email.strip():
        st.error(
            "Enter a lab account email. Authenticated surface mapping "
            "requires a test account."
        )

    elif not password:
        st.error(
            "Enter the lab account password. The mapper needs it "
            "to authenticate."
        )

    elif not CONFIG.exists():
        st.error("Authorization configuration is missing.")

    else:
        try:
            st.info(
                "Assessment started. Authenticated surface mapping "
                "will be attempted."
            )

            with st.spinner("Running the three assessment stages..."):
                result, command = run_assessment(
                    target,
                    email,
                    password,
                    uploaded_specs,
                )

            output = (result.stdout or "") + (
                "\nSTDERR:\n" + result.stderr
                if result.stderr else ""
            )

            # Never retain the password in Streamlit session state.
            password = ""

            # Read the mapper's machine-readable result, not console text.
            # The log may omit "Unlocked by login" even when login succeeded
            # but no endpoints changed access state.
            endpoint_report = load_json(REPORT / "endpoints.json")
            authenticated = (
                isinstance(endpoint_report, dict)
                and endpoint_report.get("authenticated_run") is True
            )

            st.session_state["last_run"] = {
                "returncode": result.returncode,
                "stdout": output,
                "authenticated": authenticated,
                "command": command,
            }

        except subprocess.TimeoutExpired:
            st.session_state["last_run"] = {
                "returncode": -1,
                "stdout": "Assessment timed out after 30 minutes.",
                "authenticated": False,
                "command": [],
            }

        except Exception as exc:
            st.session_state["last_run"] = {
                "returncode": -1,
                "stdout": str(exc),
                "authenticated": False,
                "command": [],
            }


last_run = st.session_state.get("last_run")

if last_run:
    if last_run["returncode"] == 0:
        st.success("Assessment pipeline finished.")

        if last_run["authenticated"]:
            st.success("Surface mapper reported authenticated mapping.")
        else:
            st.warning(
                "Authenticated mapping was not confirmed. "
                "Check the execution log before trusting access comparisons."
            )
    else:
        st.error("Assessment finished with errors or incomplete stages.")

    with st.expander(
        "Execution log",
        expanded=last_run["returncode"] != 0,
    ):
        st.code(last_run["stdout"], language="text")


combined_findings = load_findings_csv(REPORT / "combined.csv")
combined = (
    {
        "findings": combined_findings,
        "summary": summarize_findings(combined_findings),
    }
    if combined_findings is not None
    else None
)

st.subheader("Assessment overview")
module_counts = {}
if isinstance(combined, dict):
    module_counts = combined.get("summary", {}).get("by_module", {}) or {}

cols = st.columns(3)
module_cards = [
    ("Attack surface", "surface", "surface.json"),
    ("API authorization", "authz", "authz.json"),
    ("Supply chain", "supply", "supply.json"),
]

for col, (label, module_key, filename) in zip(cols, module_cards):
    if module_key in module_counts:
        count = module_counts[module_key]
        status = "from combined report"
    else:
        module_data = load_json(REPORT / filename)
        count = len(findings_from(module_data)) if module_data is not None else "—"
        status = "module report" if module_data is not None else "Not run"
    col.metric(label, count, status)

if combined:
    st.subheader("Combined security findings")

    summary = combined.get("summary", {})
    severity = summary.get("by_severity", {})

    cols = st.columns(6)

    metrics = [
        ("Total findings", summary.get("total", 0)),
        ("Critical", severity.get("critical", 0)),
        ("High", severity.get("high", 0)),
        ("Medium", severity.get("medium", 0)),
        ("Low", severity.get("low", 0)),
        ("Info", severity.get("info", 0)),
    ]

    for col, (label, value) in zip(cols, metrics):
        col.metric(label, value)

    rows = combined.get("findings", [])

    if rows:
        st.dataframe(
            rows,
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No findings were recorded. This is not proof that the target is secure.")

    csv_path = REPORT / "combined.csv"
    pdf_path = REPORT / "combined.pdf"
    if csv_path.exists():
        download_cols = st.columns(2)
        download_cols[0].download_button(
            "Download findings CSV",
            csv_path.read_bytes(),
            "ciiscope_combined.csv",
            "text/csv",
        )
        if pdf_path.exists():
            download_cols[1].download_button(
                "Download explanatory PDF",
                pdf_path.read_bytes(),
                "ciiscope_combined.pdf",
                "application/pdf",
            )
        else:
            st.warning("The explanatory PDF has not been generated yet.")

    auth_report = load_json(REPORT / "authz.json") or {}
    auth_details = auth_report.get("test_summary", {})
    if auth_details:
        st.subheader("Authorization test summary")
        tests = auth_details.get("tests", [])
        if tests:
            st.dataframe(tests, use_container_width=True, hide_index=True)

    ssrf_indicators = auth_report.get("ssrf_indicators", [])
    if isinstance(ssrf_indicators, list) and ssrf_indicators:
        confirmed_ssrf = [
            item for item in ssrf_indicators
            if isinstance(item, dict)
            and item.get("classification") == "confirmed"
        ]
        suspected_ssrf = [
            item for item in ssrf_indicators
            if isinstance(item, dict)
            and item.get("classification") != "confirmed"
        ]

        if confirmed_ssrf:
            st.success(f"Confirmed SSRF validation: {len(confirmed_ssrf)} finding(s)")
            for item in confirmed_ssrf:
                method = str(item.get("method", ""))
                path = str(item.get("path", item.get("endpoint", "Unknown endpoint")))
                st.markdown(f"**{method} {path}** — {item.get('title', 'Server-Side Request Forgery')}")
                evidence = item.get("evidence", {})
                if isinstance(evidence, dict):
                    callback = evidence.get("callback_received")
                    listener_status = evidence.get("listener_status")
                    if callback is True:
                        st.caption(
                            "Evidence: controlled callback received"
                            + (f" (listener HTTP {listener_status})" if listener_status is not None else "")
                            + "."
                        )
                    else:
                        st.caption("Evidence details are available in the combined report.")
        elif suspected_ssrf:
            st.warning(
                f"SSRF indicators found: {len(suspected_ssrf)} suspected; "
                "these have not been confirmed by runtime validation."
            )
        else:
            st.info("No SSRF indicators were reported.")

else:
    st.info(
        "No combined report found yet. Configure the lab and run "
        "an assessment to populate this dashboard."
    )


with st.expander("What each module does"):
    st.markdown(
        "- **Attack surface mapping:** discovers endpoints and reviews "
        "selected web security controls.\n"
        "- **API authorization:** checks BOLA, BFLA and session behaviour "
        "using configured lab identities.\n"
        "- **Supply-chain analysis:** checks dependency and extension-related "
        "risks.\n\n"
        "The dashboard displays the module outputs; it does not replace "
        "the underlying security checks."
    )


st.markdown(
    '<p class="small-note">CIIScope · Local dashboard · '
    'Use only with explicit authorization</p>',
    unsafe_allow_html=True,
)
