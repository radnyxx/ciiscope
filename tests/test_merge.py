import csv
import json

from tools import merge_reports as mr


def finding(mod, i, title, sev="high", target="t"):
    return {"id": "%s-%03d" % (mod, i), "module": mod, "title": title, "severity": sev,
            "target": target, "evidence": "<script>x</script>", "fix": "f"}


def write(d, name, data):
    (d / (name + ".json")).write_text(json.dumps(data))


def test_merge_sorts_dedupes_and_skips_missing(tmp_path):
    write(tmp_path, "surface", [finding("surface", 1, "Missing CSP", "low")])
    write(tmp_path, "supply", [finding("supply", 1, "eval", "high"), finding("supply", 2, "eval", "high")])
    assert mr.main(["--dir", str(tmp_path)]) == 0
    with (tmp_path / "combined.csv").open(encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert [row["module"] for row in rows] == ["supply", "surface"]
    assert [row["severity"] for row in rows] == ["high", "low"]
    assert rows[0]["impact"] and rows[0]["danger"] and rows[0]["fix"] == "f"
    assert (tmp_path / "combined.pdf").read_bytes().startswith(b"%PDF-")
    assert not (tmp_path / "combined.json").exists()
    assert not (tmp_path / "combined.html").exists()


def test_bad_items_are_reported_not_fatal(tmp_path):
    write(tmp_path, "authz", [{"id": "x"}, finding("authz", 1, "BOLA", "weird")])
    write(tmp_path, "supply", [finding("supply", 1, "ok", "medium")])
    findings, problems = mr.load_findings(str(tmp_path))
    assert len(findings) == 1 and len(problems) >= 3


def test_csv_preserves_evidence_as_data_and_sanitizes_formulas(tmp_path):
    item = finding("supply", 1, "t")
    item["title"] = "<script>x</script>"
    item["evidence"] = "=1+1"
    write(tmp_path, "supply", [item])
    mr.main(["--dir", str(tmp_path)])
    with (tmp_path / "combined.csv").open(encoding="utf-8-sig", newline="") as fh:
        row = next(csv.DictReader(fh))
    assert row["evidence"].startswith("'")
    assert row["title"] == "<script>x</script>"


def test_object_style_file_and_dict_evidence(tmp_path):
    item = finding("authz", 1, "BOLA", "high")
    item["evidence"] = {"actor": "user_a", "status": 200}
    (tmp_path / "authz.json").write_text(json.dumps({"findings": [item], "test_summary": {}}))
    assert mr.main(["--dir", str(tmp_path)]) == 0
    with (tmp_path / "combined.csv").open(encoding="utf-8-sig", newline="") as fh:
        row = next(csv.DictReader(fh))
    assert row["module"] == "authz"
    assert '"actor": "user_a"' in row["evidence"]


def test_empty_findings_still_produce_a_successful_report(tmp_path):
    for module in ("surface", "authz", "supply"):
        write(tmp_path, module, [])
    (tmp_path / "combined.json").write_text("{}")
    (tmp_path / "combined.html").write_text("stale")

    assert mr.main(["--dir", str(tmp_path)]) == 0
    with (tmp_path / "combined.csv").open(encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert rows == []
    assert (tmp_path / "combined.pdf").read_bytes().startswith(b"%PDF-")
    assert not (tmp_path / "combined.json").exists()
    assert not (tmp_path / "combined.html").exists()


def test_finding_explanations_are_cautious_for_dependency_and_ssrf_cases():
    dependency_impact, dependency_danger = mr.explain_finding(
        finding("supply", 1, "requests 2.x is affected by CVE-1234")
    )
    ssrf_impact, ssrf_danger = mr.explain_finding(
        finding("authz", 1, "Suspected SSRF indicator")
    )
    assert "reported as affected" in dependency_impact
    assert "conditions apply" in dependency_danger
    assert "candidate" in ssrf_impact
    assert "not as proof" in ssrf_danger
