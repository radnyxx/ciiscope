"""Passive URL-fetch sink indicators; active validation is deliberately opt-in and constrained."""
def identify_ssrf_indicators(inventory,config):
    terms=[x.lower() for x in config.get("ssrf",{}).get("candidate_terms",["url","fetch","import","proxy","callback","webhook","image"])]
    out=[]
    for e in inventory["endpoints"]:
        if any(term in e["path"].lower() for term in terms):
            out.append({"path":e["path"],"method":e["method"],"classification":"suspected-indicator",
                        "reason":"Endpoint name matches configured URL-fetch indicator; not proof of SSRF"})
    return out
