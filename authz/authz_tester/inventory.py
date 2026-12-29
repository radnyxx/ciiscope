"""Importer for the attack-surface mapper's JSON and CSV exports."""
import csv, json
from pathlib import Path

REQUIRED=("path","method","source","status_anon","access_anon","status_auth","access_auth","change","content_type")
def _record(row, index):
    missing=[k for k in REQUIRED if k not in row or k in ("path","method","source") and not str(row[k] or "").strip()]
    if missing: raise ValueError(f"endpoint row {index}: missing fields {missing}")
    r=dict(row)
    r["path"]=str(r["path"]) # deliberately do not normalize path
    r["method"]=str(r["method"]).upper()
    for k in ("status_anon","status_auth"):
        try: r[k]=int(r[k]) if str(r[k]).strip() else None
        except (TypeError,ValueError): r[k]=None
    r["discovery_metadata"]={k:v for k,v in row.items() if k not in REQUIRED}
    r["manual_verification_required"]=str(r.get("source","")).lower()=="js-fragment"
    return r

def load_inventory(path):
    p=Path(path)
    if p.suffix.lower()==".json":
        raw=json.loads(p.read_text(encoding="utf-8-sig"))
        if not isinstance(raw,dict) or not isinstance(raw.get("api_endpoints"),list):
            raise ValueError("JSON inventory must contain api_endpoints array")
        rows=raw["api_endpoints"]; metadata={k:v for k,v in raw.items() if k!="api_endpoints"}
    elif p.suffix.lower()==".csv":
        with p.open(encoding="utf-8-sig",newline="") as f: rows=list(csv.DictReader(f))
        metadata={}
    else: raise ValueError("Inventory must be .json or .csv")
    valid=[]; errors=[]
    for i,row in enumerate(rows,1):
        try: valid.append(_record(row,i))
        except ValueError as e: errors.append(str(e))
    unlocked=[r for r in valid if r["change"]=="unlocked-by-login"]
    role=[r for r in valid if r["access_anon"]=="requires-auth" and r["access_auth"]=="requires-auth"]
    return {"target_metadata":metadata,"endpoints":valid,"errors":errors,
      "summary":{"total_rows":len(rows),"imported":len(valid),"invalid":len(errors),
      "unlocked_by_login":len(unlocked),"role_candidates":len(role),
      "manual_verification":sum(r["manual_verification_required"] for r in valid)}}
