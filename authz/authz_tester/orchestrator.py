from collections import Counter
from .inventory import load_inventory
from .bola import run_bola
from .bfla import run_bfla
from .sessions import run_session_checks
from .ssrf import identify_ssrf_indicators
from .reporting import write_report
class Results:
    def __init__(self): self.items=[]
    def add(self,module,status,test,detail): self.items.append({"module":module,"status":status,"test":str(test),"detail":detail})
    def summary(self):
        c=Counter(x["status"] for x in self.items)
        return {"total":len(self.items),"passed":c["passed"],"failed":c["failed"],
                "inconclusive":c["inconclusive"],"skipped":c["skipped"],"error":c["error"],
                "tests":self.items}
def run(config,api,tokens):
    print("[+] Loading endpoint inventory")
    inv=load_inventory(config["inventory_path"])
    print("[+] Inventory:",inv["summary"])
    print("[+] Identifying authorization candidates")
    print("    unlocked-by-login:",inv["summary"]["unlocked_by_login"],
          "| role candidates:",inv["summary"]["role_candidates"])
    res=Results(); findings=[]
    print("[+] Running BOLA tests"); findings+=run_bola(config,api,tokens,res)
    print("[+] Running BFLA tests"); findings+=run_bfla(config,api,tokens,res)
    protected=config.get("tests",{}).get("session",{}).get("protected_path")
    if protected:
        print("[+] Running session tests"); findings+=run_session_checks(api,protected,config,res)
    indicators=identify_ssrf_indicators(inv,config)
    print("[+] Generating report")
    path=write_report(findings,res.summary(),indicators,config.get("report_path","report/authz.json"))
    return inv,res.summary(),indicators,path,findings
