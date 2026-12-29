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
    data = json.loads((tmp_path / "combined.json").read_text())
    assert [f["module"] for f in data["findings"]] == ["supply", "surface"]       # high before low, duplicate gone
    assert data["summary"]["by_module"] == {"surface": 1, "authz": 0, "supply": 1}
    assert any("authz.json not found" in n for n in data["notes"])


def test_bad_items_are_reported_not_fatal(tmp_path):
    write(tmp_path, "authz", [{"id": "x"}, finding("authz", 1, "BOLA", "weird")])
    write(tmp_path, "supply", [finding("supply", 1, "ok", "medium")])
    findings, problems = mr.load_findings(str(tmp_path))
    assert len(findings) == 1 and len(problems) >= 3


def test_html_escapes_evidence(tmp_path):
    write(tmp_path, "supply", [finding("supply", 1, "t")])
    mr.main(["--dir", str(tmp_path)])
    page = (tmp_path / "combined.html").read_text()
    assert "<script>x</script>" not in page and "&lt;script&gt;" in page


def test_object_style_file_and_dict_evidence(tmp_path):
    item = finding("authz", 1, "BOLA", "high")
    item["evidence"] = {"actor": "user_a", "status": 200}
    (tmp_path / "authz.json").write_text(json.dumps({"findings": [item], "test_summary": {}}))
    assert mr.main(["--dir", str(tmp_path)]) == 0
    data = json.loads((tmp_path / "combined.json").read_text())
    assert data["summary"]["by_module"]["authz"] == 1
    assert "&quot;actor&quot;" in (tmp_path / "combined.html").read_text()


def test_empty_findings_still_produce_a_successful_report(tmp_path):
    for module in ("surface", "authz", "supply"):
        write(tmp_path, module, [])

    assert mr.main(["--dir", str(tmp_path)]) == 0
    data = json.loads((tmp_path / "combined.json").read_text())
    assert data["summary"]["total"] == 0
    assert (tmp_path / "combined.html").exists()
