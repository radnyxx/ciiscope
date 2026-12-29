from pathlib import Path
from urllib.parse import urlparse
import yaml, ipaddress

def load_config(path="config.yaml"):
    with open(path, encoding="utf-8") as f: cfg=yaml.safe_load(f) or {}
    u=urlparse(cfg.get("base_url",""))
    if u.scheme not in ("http","https") or not u.hostname:
        raise ValueError("base_url must be an absolute HTTP(S) URL")
    allowed=cfg.get("allowed_hosts", ["127.0.0.1","localhost","::1"])
    host=u.hostname
    permitted=host in allowed
    try: permitted = permitted or ipaddress.ip_address(host).is_private or ipaddress.ip_address(host).is_loopback
    except ValueError: pass
    if not permitted: raise ValueError("Safety check blocked target: host is not explicitly allowed/private")
    is_local = host == "localhost"
    try:
        addr = ipaddress.ip_address(host)
        is_local = is_local or addr.is_loopback or addr.is_private
    except ValueError:
        pass
    if u.scheme=="http" and not is_local:
        raise ValueError("Plain HTTP is restricted to private/loopback lab targets")
    return cfg
