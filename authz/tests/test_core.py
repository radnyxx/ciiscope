import json, tempfile
from pathlib import Path
import pytest
from authz_tester.inventory import load_inventory
from authz_tester.client import extract_json_path
from authz_tester.config import load_config
from authz_tester.reporting import write_report

def test_inventory_json_and_priorities(tmp_path):
    p=tmp_path/"s.json"
    p.write_text(json.dumps({"target":"http://127.0.0.1:3001","api_endpoints":[
      {"path":"/x/","method":"GET","source":"js","status_anon":401,"access_anon":"requires-auth",
       "status_auth":200,"access_auth":"public","change":"unlocked-by-login","content_type":"application/json"}]}))
    got=load_inventory(p)
    assert got["summary"]["unlocked_by_login"]==1
    assert got["endpoints"][0]["path"]=="/x/"

def test_inventory_csv(tmp_path):
    p=tmp_path/"s.csv"
    p.write_text("path,method,source,status_anon,access_anon,status_auth,access_auth,change,content_type\n/a,GET,js,401,requires-auth,403,requires-auth,same,application/json\n")
    assert load_inventory(p)["summary"]["role_candidates"]==1

def test_bad_row_reported(tmp_path):
    p=tmp_path/"bad.json"; p.write_text(json.dumps({"api_endpoints":[{"path":"/x"}]}))
    assert load_inventory(p)["summary"]["invalid"]==1

def test_token_extraction():
    assert extract_json_path({"auth":{"token":"abc"}},"auth.token")=="abc"
    with pytest.raises(ValueError): extract_json_path({},"auth.token")

def test_local_target_guard(tmp_path):
    p=tmp_path/"c.yaml"; p.write_text('base_url: "http://127.0.0.1:3001"')
    assert load_config(p)["base_url"].endswith("3001")
    p.write_text('base_url: "https://example.com"')
    with pytest.raises(ValueError): load_config(p)

def test_report(tmp_path):
    p=write_report([],{"passed":0},[] ,tmp_path/"report/authz.json")
    assert json.loads(p.read_text())["findings"]==[]
