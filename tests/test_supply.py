import json
import struct
import zipfile

import pytest

from supply import deps, extdiff
from supply.cli import main
from supply.finding import risk_level


# ------------------------------------------------------------------ fixtures

def make_ext(folder, manifest, files=None):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "manifest.json").write_text(json.dumps(manifest))
    for name, text in (files or {}).items():
        (folder / name).write_text(text)
    return str(folder)


V1 = {"manifest_version": 3, "name": "Test", "version": "1.0", "permissions": ["storage"]}
V2 = {
    "manifest_version": 3, "name": "Test", "version": "1.1",
    "permissions": ["storage", "tabs"],
    "content_security_policy": {"extension_pages": "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'"},
}


@pytest.fixture
def pair(tmp_path):
    old = make_ext(tmp_path / "v1", V1, {"app.js": "console.log('hi');"})
    new = make_ext(tmp_path / "v2", V2, {"app.js": "eval('1+1');"})
    return old, new


def titles(findings):
    return [f.title for f in findings]


# ------------------------------------------------------------------ extension diff

def test_planted_changes_are_flagged(pair):
    old, new = (extdiff.load_extension(p) for p in pair)
    findings = extdiff.diff_extensions(old, new)
    t = " | ".join(titles(findings))
    assert "New permissions granted (medium risk)" in t      # tabs
    assert "Content-Security-Policy weakened" in t
    assert "eval() calls introduced" in t
    assert extdiff.score(findings) >= 7                       # high
    assert risk_level(extdiff.score(findings)) == "high"


def test_same_version_has_no_findings(pair):
    old = extdiff.load_extension(pair[0])
    assert extdiff.diff_extensions(old, extdiff.load_extension(pair[0])) == []


def test_broad_host_and_content_scripts(tmp_path):
    old = make_ext(tmp_path / "a", V1)
    new = make_ext(tmp_path / "b", dict(V1, host_permissions=["<all_urls>"],
                   content_scripts=[{"matches": ["*://*/*"], "js": ["c.js"]}]), {"c.js": "1"})
    t = titles(extdiff.diff_extensions(extdiff.load_extension(old), extdiff.load_extension(new)))
    assert any("every website" in x and "site access" in x for x in t)
    assert "Content scripts now run on every website" in t


def test_specific_hosts_are_low(tmp_path):
    old = make_ext(tmp_path / "a", V1)
    new = make_ext(tmp_path / "b", dict(V1, host_permissions=["https://example.com/*"]))
    f = extdiff.diff_extensions(extdiff.load_extension(old), extdiff.load_extension(new))
    assert [x.severity for x in f] == ["low"]


def test_csp_remote_and_unsafe_eval():
    risks = extdiff.csp_risks("script-src 'self' 'unsafe-eval' https://cdn.evil.test; object-src 'self'")
    assert risks[("script-src", "'unsafe-eval'")] == "high"
    assert risks[("script-src", "https://cdn.evil.test")] == "high"
    assert ("script-src", "'self'") not in risks


def test_csp_unchanged_not_reported(tmp_path):
    m = dict(V1, content_security_policy={"extension_pages": "script-src 'self' 'wasm-unsafe-eval'"})
    a = make_ext(tmp_path / "a", m)
    b = make_ext(tmp_path / "b", dict(m, version="2"))
    assert extdiff.diff_extensions(extdiff.load_extension(a), extdiff.load_extension(b)) == []


def test_remote_script_in_html(tmp_path):
    a = make_ext(tmp_path / "a", V1, {"p.html": "<script src='p.js'></script>"})
    b = make_ext(tmp_path / "b", V1, {"p.html": "<script src='https://x.test/p.js'></script>"})
    t = titles(extdiff.diff_extensions(extdiff.load_extension(a), extdiff.load_extension(b)))
    assert "Remote <script> tag introduced" in t


def test_obfuscation_only_when_new(tmp_path):
    junk = "var " + ";var ".join("_0x%04x=%d" % (i, i) for i in range(30)) + ";"
    a = make_ext(tmp_path / "a", V1, {"a.js": "x=1"})
    b = make_ext(tmp_path / "b", V1, {"a.js": "x=1", "load.js": junk})
    t = titles(extdiff.diff_extensions(extdiff.load_extension(a), extdiff.load_extension(b)))
    assert "Obfuscated-looking code appeared" in t
    # already obfuscated in old -> not a regression
    c = make_ext(tmp_path / "c", V1, {"load.js": junk})
    d = make_ext(tmp_path / "d", V1, {"load.js": junk})
    assert extdiff.diff_extensions(extdiff.load_extension(c), extdiff.load_extension(d)) == []


def test_plain_minified_code_is_not_obfuscation():
    assert extdiff.obfuscation_reasons("var a=1;" * 5000) == []


def test_update_url_change(tmp_path):
    a = make_ext(tmp_path / "a", V1)
    b = make_ext(tmp_path / "b", dict(V1, update_url="https://updates.evil.test/u.xml"))
    t = titles(extdiff.diff_extensions(extdiff.load_extension(a), extdiff.load_extension(b)))
    assert "Update source changed" in t


# ------------------------------------------------------------------ loading safety

def test_zip_and_crx3_are_readable(tmp_path):
    z = tmp_path / "e.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("manifest.json", json.dumps(V1))
        zf.writestr("a.js", "1")
    assert extdiff.load_extension(str(z)).name == "Test"
    crx = tmp_path / "e.crx"
    crx.write_bytes(b"Cr24" + struct.pack("<II", 3, 4) + b"HDRX" + z.read_bytes())
    assert extdiff.load_extension(str(crx)).version == "1.0"


def test_zip_slip_is_rejected(tmp_path):
    z = tmp_path / "bad.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("manifest.json", json.dumps(V1))
        zf.writestr("../evil.js", "1")
    with pytest.raises(extdiff.ExtensionError):
        extdiff.load_extension(str(z))


def test_missing_or_bad_manifest(tmp_path):
    (tmp_path / "empty").mkdir()
    with pytest.raises(extdiff.ExtensionError):
        extdiff.load_extension(str(tmp_path / "empty"))
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "manifest.json").write_text("{nope")
    with pytest.raises(extdiff.ExtensionError):
        extdiff.load_extension(str(tmp_path / "bad"))


# ------------------------------------------------------------------ dependencies

def test_parse_requirements():
    pk, un = deps.parse_requirements("# c\nrequests==2.19.0\nDjango[argon2]==3.0.1 # x\nflask>=2\n-r other.txt\n")
    assert [(p.name, p.version) for p in pk] == [("requests", "2.19.0"), ("Django", "3.0.1")]
    assert un == ["flask>=2"]


def test_parse_package_lock_v3_and_v1():
    v3 = {"packages": {"": {"name": "root"}, "node_modules/lodash": {"version": "4.17.4"},
                       "node_modules/@babel/core": {"version": "7.0.0"}}}
    assert {(p.name, p.version) for p in deps.parse_package_lock(v3)} == {("lodash", "4.17.4"), ("@babel/core", "7.0.0")}
    v1 = {"dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}}
    assert {p.name for p in deps.parse_package_lock(v1)} == {"a", "b"}


def test_parse_cyclonedx_purls():
    sbom = {"components": [{"purl": "pkg:npm/%40babel/core@7.0.0"}, {"purl": "pkg:pypi/requests@2.19.0"},
                           {"purl": "pkg:maven/org.x/lib@1.0"}, {"purl": "pkg:deb/ubuntu/curl@7"}]}
    got = {(p.ecosystem, p.name, p.version) for p in deps.parse_cyclonedx(sbom)}
    assert got == {("npm", "@babel/core", "7.0.0"), ("PyPI", "requests", "2.19.0"), ("Maven", "org.x:lib", "1.0")}


VULN = {"id": "GHSA-xxxx", "aliases": ["CVE-2018-18074"], "summary": "Credential leak on redirect",
        "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"name": "requests"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}]}]}


def test_osv_lookup_with_mock_http():
    pkg = deps.Package("requests", "2.19.0", "PyPI")
    clean = deps.Package("six", "1.16.0", "PyPI")

    def post(url, body):
        assert url == deps.OSV_BATCH
        return {"results": [{"vulns": [{"id": "GHSA-xxxx"}]} if q["package"]["name"] == "requests" else {}
                            for q in body["queries"]]}

    entries = deps.osv_lookup([pkg, clean], post=post, get=lambda url: VULN)
    findings = deps.findings_from_vulns(entries)
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "high" and "CVE-2018-18074" in f.title
    assert "2.20.0" in f.fix and f.target == "PyPI:requests@2.19.0"


def test_duplicate_advisories_are_merged():
    pkg = deps.Package("requests", "2.19.0", "PyPI")
    other = dict(VULN, id="PYSEC-1", aliases=["CVE-2018-18074", "GHSA-xxxx"])
    assert len(deps.findings_from_vulns([(pkg, VULN, None), (pkg, other, None)])) == 1


def test_osv_scanner_output_uses_cvss_group_severity():
    out = {"results": [{"packages": [{"package": {"name": "requests", "version": "2.19.0", "ecosystem": "PyPI"},
                                      "vulnerabilities": [dict(VULN, database_specific={})],
                                      "groups": [{"ids": ["GHSA-xxxx"], "max_severity": "9.8"}]}]}]}
    f = deps.findings_from_vulns(deps.parse_osv_scanner(out))
    assert f[0].severity == "critical"


def test_network_failure_gives_clear_error():
    import urllib.error

    def boom(*a):
        raise urllib.error.URLError("offline")

    with pytest.raises(deps.DepsError):
        deps.osv_lookup([deps.Package("a", "1", "npm")], post=boom)


# ------------------------------------------------------------------ CLI

def test_cli_writes_shared_format(pair, tmp_path, capsys):
    out = tmp_path / "report" / "supply.json"
    code = main(["scan", "--ext", pair[0], pair[1], "--out", str(out), "--fail-on", "7"])
    assert code == 2
    data = json.loads(out.read_text())
    assert data and set(["id", "module", "title", "severity", "target", "evidence", "fix"]) <= set(data[0])
    assert data[0]["id"] == "P3-001" and data[0]["module"] == "supply"
    assert (tmp_path / "report" / "supply_summary.json").exists()


def test_cli_requires_an_input(capsys):
    with pytest.raises(SystemExit):
        main(["scan"])


# ------------------------------------------------------------------ hardening (real-world files)

def test_comments_do_not_count_as_code(tmp_path):
    a = make_ext(tmp_path / "a", V1, {"a.js": "x=1"})
    b = make_ext(tmp_path / "b", V1, {"a.js": "// eval('x')\n/* new Function('y') */ var u = 'http://x.test//y';"})
    assert extdiff.diff_extensions(extdiff.load_extension(a), extdiff.load_extension(b)) == []
    assert extdiff.strip_js_comments("a='http://x'; // c") .startswith("a='http://x';")


def test_manifest_with_comments_and_localized_name(tmp_path):
    d = tmp_path / "e"
    (d / "_locales" / "en").mkdir(parents=True)
    (d / "manifest.json").write_text('{\n // comment\n "manifest_version": 3, "name": "__MSG_appName__",'
                                     ' "version": "1", "default_locale": "en"}')
    (d / "_locales" / "en" / "messages.json").write_text('{"appName": {"message": "Real Name"}}')
    ext = extdiff.load_extension(str(d))
    assert ext.name == "Real Name"


def test_osv_scanner_summary_counts_vulnerable_packages(tmp_path, monkeypatch):
    sample = {"results": [{"packages": [
        {"package": {"name": "requests", "version": "2.19.0", "ecosystem": "PyPI"}, "vulnerabilities": [VULN], "groups": []},
        {"package": {"name": "urllib3", "version": "1.23", "ecosystem": "PyPI"},
         "vulnerabilities": [dict(VULN, id="GHSA-2", aliases=[])], "groups": []}]}]}
    monkeypatch.setattr(deps, "run_osv_scanner", lambda root: sample)
    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    findings, summary = deps.scan_dependencies(str(tmp_path), which=lambda n: "x" if n == "osv-scanner" else None)
    assert summary["vulnerable_packages"] == 2 and summary["packages_listed"] == 1
    assert "packages_seen" not in summary
