def make_finding(fid,title,severity,target,evidence,fix):
    return {"id":fid,"module":"API Authorization","title":title,"severity":severity,
            "target":target,"evidence":evidence,"fix":fix}
