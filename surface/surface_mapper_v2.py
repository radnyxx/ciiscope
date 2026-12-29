#!/usr/bin/env python3
"""
surface_mapper_v2.py - attack surface mapper for LOCAL LAB web apps
(OWASP Juice Shop, crAPI, DVWA, etc.)   Version 2.1

What it does
  * crawls pages and follows JavaScript chunk files to find routes and API paths
  * discovers sub-paths (for example /rest/products + /search) and ignores
    catch-all routes that answer every guess (for example /rest/track-order/<anything>)
  * labels each endpoint: public, requires-auth, no-get-route, not-found, ...
  * optional login with YOUR OWN lab test account: maps anonymous AND logged-in views
  * writes the endpoint list for the authorization module (report/endpoints.json/.csv)
  * writes configuration FINDINGS in the team format (report/surface.json)

Safety: runs only against localhost / private IPs (every redirect is checked too).
Probing uses GET only. The only non-GET request is the login POST, and only if you
give a test account.

Install:  py -m pip install requests beautifulsoup4
Run:      py surface_mapper_v2.py http://127.0.0.1:3001
Login:    py surface_mapper_v2.py http://127.0.0.1:3001 --email you@example.com
          (the password comes from the MAPPER_PASSWORD variable, or you are asked for it)
"""

import argparse
import base64
import csv
import getpass
import ipaddress
import json
import os
import random
import re
import socket
import string
import sys
import time
from collections import Counter, deque
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from importers import read_endpoints
from tls_check import TRUST_TITLE, check_tls

API_RE = re.compile(r'["\'`](/(?:api|rest|graphql|v[0-9]+)[A-Za-z0-9_\-./{}:]*)["\'`]')
ROUTE_RE = re.compile(r'path:\s*["\'`]([A-Za-z0-9_\-/:.]+)["\'`]')
FRAG_RE = re.compile(r'["\'`](/[a-z][A-Za-z0-9_\-]{2,30})["\'`]')
JS_REF_RE = re.compile(r'["\'`]\.?/?([A-Za-z0-9_\-./]+\.js)["\'`]')

SPEC_PATHS = [
    "/robots.txt", "/sitemap.xml", "/swagger.json", "/openapi.json",
    "/api-docs", "/api/docs", "/v2/api-docs", "/v3/api-docs",
    "/swagger-ui.html", "/.well-known/security.txt", "/ftp",
]
# Normal files: reported as information only. Anything else found here is a finding.
HARMLESS_SPEC = {"/robots.txt", "/sitemap.xml", "/.well-known/security.txt"}

INTERESTING_HEADERS = [
    "server", "x-powered-by", "content-security-policy",
    "strict-transport-security", "x-frame-options",
    "x-content-type-options", "access-control-allow-origin",
]
HEADER_RULES = {   # header -> (severity, fix)
    "content-security-policy": ("medium", "Send a Content-Security-Policy header that limits where scripts can load from."),
    "x-frame-options": ("low", "Send X-Frame-Options (or a CSP frame-ancestors rule) to stop clickjacking."),
    "x-content-type-options": ("low", "Send 'X-Content-Type-Options: nosniff'."),
    "strict-transport-security": ("low", "Serve the site over HTTPS and send Strict-Transport-Security."),
}

HIT = {"public", "requires-auth", "exists-other-method", "other"}
GUESS_BASE_STATES = ("server-error", "not-found", "exists-other-method", "html-fallback", "no-get-route")
TIMEOUT = 8
DEFAULT_DELAY = 0.05  # seconds between requests (be polite to the lab)
DELAY = DEFAULT_DELAY
MAX_REDIRECTS = 5
STATS = Counter()
_scope_cache = {}


# --------------------------------------------------------------------------- scope and fetching

def host_in_scope(host):
    """True only for loopback or private addresses (lab targets)."""
    if host in _scope_cache:
        return _scope_cache[host]
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
        ok = ip.is_loopback or ip.is_private
    except Exception:
        ok = False
    _scope_cache[host] = ok
    return ok


def check_scope(url):
    host = urlparse(url).hostname
    if not host:
        sys.exit("Invalid URL")
    if not host_in_scope(host):
        sys.exit("Refusing to scan %s: lab/local targets only." % host)


def fetch(session, url):
    """GET with a scope check on every redirect hop. Returns None if blocked or failed."""
    for _ in range(MAX_REDIRECTS + 1):
        host = urlparse(url).hostname
        if not host or not host_in_scope(host):
            STATS["blocked_out_of_scope"] += 1
            return None
        if DELAY:
            time.sleep(DELAY)
        try:
            r = session.get(url, timeout=TIMEOUT, allow_redirects=False, verify=session.verify)
        except requests.RequestException:
            STATS["request_errors"] += 1
            return None
        if r.status_code in (301, 302, 303, 307, 308):
            loc = r.headers.get("location")
            if not loc:
                return r
            url = urljoin(url, loc)
            continue
        return r
    STATS["too_many_redirects"] += 1
    return None


def crawl(session, base, max_pages):
    origin = urlparse(base).netloc
    seen, queue = set(), deque([base])
    pages, forms, scripts = [], [], set()
    while queue and len(seen) < max_pages:
        url = queue.popleft().split("#")[0]
        if url in seen:
            continue
        seen.add(url)
        r = fetch(session, url)
        if r is None or "text/html" not in r.headers.get("content-type", ""):
            continue
        pages.append(url)
        soup = BeautifulSoup(r.text, "html.parser")
        for tag in soup.find_all("script", src=True):
            scripts.add(urljoin(url, tag["src"]))
        for a in soup.find_all("a", href=True):
            link = urljoin(url, a["href"]).split("#")[0]
            if urlparse(link).netloc == origin and link not in seen:
                queue.append(link)
        for f in soup.find_all("form"):
            inputs = [i.get("name") for i in f.find_all(["input", "textarea", "select"]) if i.get("name")]
            forms.append({"page": url, "action": urljoin(url, f.get("action", "")),
                          "method": f.get("method", "get").upper(), "inputs": inputs})
    return pages, forms, scripts


def analyse_js(session, base, scripts, max_files=60):
    """Read JS files, follow chunk imports, collect API paths, routes, fragments."""
    origin = urlparse(base).netloc
    api_paths, routes, frags = set(), set(), set()
    queue, seen = deque(sorted(scripts)), set()
    while queue and len(seen) < max_files:
        url = queue.popleft()
        if url in seen or urlparse(url).netloc != origin:
            continue
        seen.add(url)
        r = fetch(session, url)
        if r is None or r.status_code != 200:
            continue
        text = r.text
        api_paths.update(API_RE.findall(text))
        routes.update(ROUTE_RE.findall(text))
        frags.update(FRAG_RE.findall(text))
        for ref in JS_REF_RE.findall(text):
            nxt = urljoin(url, ref)
            if nxt not in seen:
                queue.append(nxt)
    frags -= {"/api", "/rest"}
    return sorted(api_paths), sorted(routes), sorted(frags), len(seen)


# --------------------------------------------------------------------------- classification

def classify(resp):
    if resp is None:
        return "no-response"
    code = resp.status_code
    ctype = resp.headers.get("content-type", "")
    body = resp.text[:2000] if resp.text else ""
    if "Unexpected path" in body:
        # The app has no GET handler here. The path may still exist for POST, PUT or DELETE,
        # so it is NOT labelled "not-found".
        return "no-get-route"
    if code in (401, 403):
        return "requires-auth"
    if code == 405:
        return "exists-other-method"
    if code == 404:
        return "not-found"
    if code >= 500:
        return "server-error"
    if code < 400 and "text/html" in ctype:
        return "html-fallback"
    if code < 400:
        return "public"
    return "other"


def describe(resp):
    return {
        "status": resp.status_code if resp is not None else None,
        "access": classify(resp),
        "content_type": resp.headers.get("content-type", "") if resp is not None else "",
    }


def fingerprint(resp):
    if resp is None:
        return None
    return (resp.status_code, resp.headers.get("content-type", "").split(";")[0].strip().lower())


def depth(path):
    return len([x for x in path.split("/") if x])


def is_template(path):
    return ":" in path or "{" in path or (path.endswith("/") and depth(path) >= 2)


def to_template(path):
    path = re.sub(r":[A-Za-z_]+", "{id}", path)
    if path.endswith("/"):
        path += "{id}"
    return path


def probe_one(session, base, path):
    if ":" in path or "{" in path:
        return {"status": None, "access": "parameterised-not-probed", "content_type": ""}
    return describe(fetch(session, urljoin(base, path)))


def catch_all_baseline(session, base, b):
    """Ask for a path that cannot exist. If the app still answers like a real endpoint,
    the base is a catch-all and guesses with the same answer are noise."""
    junk = "zz" + "".join(random.choice(string.ascii_lowercase) for _ in range(10))
    r = fetch(session, urljoin(base, b + "/" + junk))
    return classify(r) in HIT, fingerprint(r)


# --------------------------------------------------------------------------- login

def find_token(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.lower() in ("token", "access_token", "jwt") and isinstance(v, str):
                return v
            t = find_token(v)
            if t:
                return t
    elif isinstance(obj, list):
        for v in obj:
            t = find_token(v)
            if t:
                return t
    return None


def login(base, login_path, email, password, verify=True):
    try:
        r = requests.post(urljoin(base, login_path), json={"email": email, "password": password},
                          timeout=TIMEOUT, verify=verify)
        if r.status_code != 200:
            return None
        return find_token(r.json())
    except (requests.RequestException, ValueError):
        return None


def jwt_user_id(token):
    """Read the user's own id from the token payload (no verification: it is only a hint)."""
    try:
        part = token.split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError):
        return None
    data = payload.get("data")
    for holder in (payload, data if isinstance(data, dict) else {}):
        value = holder.get("id")
        if isinstance(value, (int, str)) and str(value).isdigit():
            return int(value)
    return None


# --------------------------------------------------------------------------- comparison and output

def compare(a, u):
    if not u:
        return ""
    if a["access"] == "requires-auth" and u["access"] == "public":
        return "unlocked-by-login"
    if a["access"] == u["access"]:
        return "same"
    return "differs"


def write_summary(path, target, rows, authenticated):
    counts = Counter(r["access_anon"] for r in rows)
    lines = ["# Attack surface summary", "", "Target: " + target, "",
             "| Access (anonymous) | Count |", "|---|---|"]
    for k, v in sorted(counts.items(), key=lambda kv: -kv[1]):
        lines.append("| %s | %d |" % (k, v))
    lines.append("| **total** | **%d** |" % len(rows))
    if authenticated:
        ch = Counter(r["change"] for r in rows)
        lines += ["", "| Anonymous vs logged-in | Count |", "|---|---|"]
        for k, v in sorted(ch.items(), key=lambda kv: -kv[1]):
            lines.append("| %s | %d |" % (k or "n/a", v))
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return counts


def cookie_headers(resp):
    try:
        return list(resp.raw.headers.getlist("Set-Cookie"))
    except Exception:
        value = resp.headers.get("set-cookie")
        return [value] if value else []


def build_findings(base, home, headers, rows, spec_found, catch_all):
    """Configuration findings in the team format (docs/FINDINGS_FORMAT.md)."""
    out = []

    def add(title, severity, target, evidence, fix):
        out.append({"id": "", "module": "surface", "title": title, "severity": severity,
                    "target": target, "evidence": evidence, "fix": fix})

    is_https = base.startswith("https://")
    for header, (sev, fix) in HEADER_RULES.items():
        if header == "strict-transport-security" and not is_https:
            continue                      # HSTS only makes sense over HTTPS
        if header not in headers:
            add("Missing security header: " + header, sev, base,
                "GET / returned no %s header" % header, fix)
    if headers.get("access-control-allow-origin") == "*":
        add("CORS allows any origin", "low", base,
            "Access-Control-Allow-Origin: * on GET /",
            "Allow only the origins that need access; never combine a wildcard with private data.")
    for h in ("x-powered-by", "server"):
        if headers.get(h):
            add("Technology disclosed in %s header" % h, "low", base,
                "%s: %s" % (h, headers[h]), "Remove or genericise the header.")

    names = {"httponly": [], "samesite": [], "secure": []}
    for raw in cookie_headers(home) if home is not None else []:
        name = raw.split("=", 1)[0].strip()
        flags = {p.strip().split("=")[0].lower() for p in raw.split(";")[1:]}
        if "httponly" not in flags:
            names["httponly"].append(name)
        if "samesite" not in flags:
            names["samesite"].append(name)
        if is_https and "secure" not in flags:
            names["secure"].append(name)
    labels = {"httponly": "HttpOnly", "samesite": "SameSite", "secure": "Secure"}
    for flag, cookies in names.items():
        if cookies:
            add("Cookie without %s flag" % labels[flag], "low", base,
                "Cookies: " + ", ".join(sorted(set(cookies))),
                "Set the %s attribute on session cookies." % labels[flag])

    for p in spec_found:
        if p not in HARMLESS_SPEC:
            add("Exposed documentation or directory: " + p, "medium", base.rstrip("/") + p,
                "GET %s returned content without login" % p,
                "Remove it from production or require authentication.")

    unlocked = [r["path"] for r in rows if r["change"] == "unlocked-by-login"]
    if unlocked:
        add("Endpoints that open after login (test these for access control)", "info", base,
            "%d endpoint(s): %s" % (len(unlocked), ", ".join(unlocked[:15])),
            "Hand over to the authorization module (BOLA/BFLA tests).")
    if catch_all:
        add("Catch-all routes ignored while mapping", "info", base,
            "; ".join("%s (%d guesses)" % kv for kv in sorted(catch_all.items())),
            "None. These paths answer every request, so guesses under them were discarded.")
    for i, f in enumerate(out, 1):
        f["id"] = "P1-%03d" % i
    return out


# --------------------------------------------------------------------------- main

def add_imported(rows, files, base, session, auth_session):
    """Add endpoints from spec/traffic files. Plain GET paths are probed; others are listed only."""
    have = {(r["method"], r["path"]) for r in rows}
    for name in files:
        try:
            source, found = read_endpoints(name, urlparse(base).netloc)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            sys.exit("Could not import %s: %s" % (name, exc))
        print("[+] %s: %d endpoint(s) from %s" % (source, len(found), name))
        for method, path in found:
            if (method, path) in have:
                continue
            have.add((method, path))
            a = u = {"status": "", "access": "not-probed", "content_type": ""}
            if method == "GET" and "{" not in path:
                url = base.rstrip("/") + "/" + path.lstrip("/")
                a = describe(fetch(session, url))
                u = describe(fetch(auth_session, url)) if auth_session else None
            elif not auth_session:
                u = None
            rows.append({
                "path": path, "method": method, "source": source,
                "status_anon": a["status"], "access_anon": a["access"],
                "status_auth": u["status"] if u else "", "access_auth": u["access"] if u else "",
                "change": compare(a, u), "content_type": a["content_type"],
                "content_type_auth": u["content_type"] if u else "", "probe_path": "",
            })


def resolve_credentials(args):
    """Return (email, password) or (None, None). The password is never taken from a visible argument
    unless the old --creds option is used (it warns, because shell history stores it)."""
    if args.creds:
        print("[!] --creds puts the password in your shell history. Use --email with "
              "MAPPER_PASSWORD or the prompt instead.", file=sys.stderr)
        email, _, pw = args.creds.partition(":")
        return email, pw
    if args.email:
        pw = os.environ.get("MAPPER_PASSWORD")
        if not pw:
            pw = getpass.getpass("Password for %s (input hidden): " % args.email)
        return args.email, pw
    return None, None


def main(argv=None):
    ap = argparse.ArgumentParser(description="Attack surface mapper v2.1 (local labs only)")
    ap.add_argument("url", help="e.g. http://127.0.0.1:3001")
    ap.add_argument("--max-pages", type=int, default=30)
    ap.add_argument("--max-probe", type=int, default=1500, help="limit on sub-path guesses")
    ap.add_argument("--email", help="email of YOUR local lab test account (optional)")
    ap.add_argument("--creds", help="DEPRECATED email:password (visible in shell history)")
    ap.add_argument("--login-path", default="/rest/user/login")
    ap.add_argument("--out", default=os.path.join("report", "endpoints"),
                    help="prefix for the endpoint files (.json, .csv, _summary.md)")
    ap.add_argument("--findings", default=os.path.join("report", "surface.json"),
                    help="where to write the findings (team format)")
    ap.add_argument("--delay", type=float, default=DEFAULT_DELAY, help="seconds between requests")
    ap.add_argument("--spec", action="append", default=[], metavar="FILE",
                    help="OpenAPI, Postman or HAR file (repeat for several)")
    args = ap.parse_args(argv)

    global DELAY
    DELAY = max(0.0, args.delay)
    STATS.clear()
    base = args.url.rstrip("/") + "/"
    check_scope(base)

    session = requests.Session()
    session.headers["User-Agent"] = "lab-surface-mapper/2.1"

    print("[+] Target: " + base)
    tls = check_tls(base)
    if any(t[0] == TRUST_TITLE for t in tls):
        session.verify = False      # still map a lab with a self-signed certificate; it is reported
    home = fetch(session, base)
    if home is None:
        sys.exit("Target not reachable. Is the app running?")
    headers = {h: home.headers[h] for h in INTERESTING_HEADERS if h in home.headers}
    is_https = base.startswith("https://")
    missing = [h for h in INTERESTING_HEADERS[2:6]
               if h not in home.headers and (h != "strict-transport-security" or is_https)]

    print("[+] Crawling pages...")
    pages, forms, scripts = crawl(session, base, args.max_pages)

    print("[+] Analysing JavaScript (following chunks)...")
    js_api, routes, frags, n_js = analyse_js(session, base, scripts)
    print("    read %d JS files, found %d API paths, %d routes, %d fragments"
          % (n_js, len(js_api), len(routes), len(frags)))

    print("[+] Checking common spec / info files...")
    spec_found = []
    for p in SPEC_PATHS:
        r = fetch(session, urljoin(base, p))
        if r is not None and r.status_code == 200 and "text/html" not in r.headers.get("content-type", ""):
            spec_found.append(p)

    print("[+] Probing %d API paths (GET only)..." % len(js_api))
    anon = {}
    for p in js_api:
        anon[p] = dict(source="js", **probe_one(session, base, p))

    bases = {"/api", "/rest"}
    for p, v in anon.items():
        if depth(p) == 2 and v["access"] in GUESS_BASE_STATES:
            bases.add(p.rstrip("/"))
    print("[+] Guessing sub-paths under %d base paths..." % len(bases))
    tried, catch_all = 0, {}
    for b in sorted(bases):
        looks_catch_all, baseline = catch_all_baseline(session, base, b)
        for f in frags:
            cand = b + f
            if cand in anon or tried >= args.max_probe:
                continue
            tried += 1
            r = fetch(session, urljoin(base, cand))
            info = describe(r)
            if info["access"] not in HIT:
                continue
            if looks_catch_all and fingerprint(r) == baseline:
                catch_all[b] = catch_all.get(b, 0) + 1      # same answer as a made-up path: noise
                continue
            anon[cand] = dict(source="js-fragment", **info)
    print("    tried %d guesses, ignored %d catch-all answers" % (tried, sum(catch_all.values())))

    auth_info, own_id, s2 = {}, None, None
    email, password = resolve_credentials(args)
    if email:
        print("[+] Logging in with the test account...")
        token = login(base, args.login_path, email, password, session.verify)
        if token:
            own_id = jwt_user_id(token)
            s2 = requests.Session()
            s2.verify = session.verify
            s2.headers.update({"User-Agent": "lab-surface-mapper/2.1", "Authorization": "Bearer " + token})
            print("[+] Re-probing every endpoint as a logged-in user...")
            for p in anon:
                auth_info[p] = probe_one(s2, base, p)
        else:
            print("[!] Login failed (check the email/password or --login-path). Anonymous map only.")

    rows = []
    for p in sorted(anon):
        a, u = anon[p], auth_info.get(p)
        rows.append({
            "path": p, "method": "GET", "source": a["source"],
            "status_anon": a["status"], "access_anon": a["access"],
            "status_auth": u["status"] if u else "",
            "access_auth": u["access"] if u else "",
            "change": compare(a, u), "content_type": a["content_type"],
            "content_type_auth": u["content_type"] if u else "", "probe_path": "",
        })

    # Endpoints that take an id (for example /rest/basket/{id}): probe once with the user's OWN id.
    if s2 is not None and own_id is not None:
        print("[+] Probing id-based endpoints with your own id (%d)..." % own_id)
        templates = sorted({to_template(p) for p in js_api if is_template(p)})
        for t in templates:
            probe_path = t.replace("{id}", str(own_id))
            a = describe(fetch(session, urljoin(base, probe_path)))
            u = describe(fetch(s2, urljoin(base, probe_path)))
            if a["access"] in HIT or u["access"] in HIT:
                rows.append({
                    "path": t, "method": "GET", "source": "js-template",
                    "status_anon": a["status"], "access_anon": a["access"],
                    "status_auth": u["status"], "access_auth": u["access"],
                    "change": compare(a, u), "content_type": a["content_type"],
                    "content_type_auth": u["content_type"], "probe_path": probe_path,
                })
    elif s2 is not None:
        print("[!] Could not read your user id from the token; id-based endpoints were not probed.")

    add_imported(rows, args.spec, base, session, s2)

    result = {
        "target": base, "authenticated_run": bool(auth_info),
        "response_headers": headers, "missing_security_headers": missing,
        "pages": pages, "forms": forms, "frontend_routes": routes,
        "spec_or_info_files": spec_found, "catch_all_bases": catch_all,
        "scan_stats": dict(STATS), "api_endpoints": rows,
    }
    out_dir = os.path.dirname(args.out)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out + ".json", "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    fields = ["path", "method", "source", "status_anon", "access_anon", "status_auth", "access_auth",
              "change", "content_type", "content_type_auth", "probe_path"]
    with open(args.out + ".csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    counts = write_summary(args.out + "_summary.md", base, rows, bool(auth_info))

    findings = build_findings(base, home, headers, rows, spec_found, catch_all)
    for title, severity, evidence, fix in tls:
        findings.append({"id": "P1-%03d" % (len(findings) + 1), "module": "surface", "title": title,
                         "severity": severity, "target": base, "evidence": evidence, "fix": fix})
    find_dir = os.path.dirname(args.findings)
    if find_dir:
        os.makedirs(find_dir, exist_ok=True)
    with open(args.findings, "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)

    print("\n==== SUMMARY ====")
    print("Pages: %d | Forms: %d | Routes: %d | Endpoints: %d | Spec files: %d"
          % (len(pages), len(forms), len(routes), len(rows), len(spec_found)))
    for k, v in sorted(counts.items(), key=lambda kv: -kv[1]):
        print("  %-26s %d" % (k, v))
    if auth_info:
        unlocked = [r["path"] for r in rows if r["change"] == "unlocked-by-login"]
        print("Unlocked by login: %d" % len(unlocked))
        for p in unlocked:
            print("   " + p)
    print("Missing security headers: " + (", ".join(missing) or "none"))
    if STATS:
        print("Notes: " + ", ".join("%s=%d" % kv for kv in sorted(STATS.items())))
    print("[+] Saved %s.json, %s.csv, %s_summary.md and %s (%d finding(s))"
          % (args.out, args.out, args.out, args.findings, len(findings)))
    return result


if __name__ == "__main__":
    main()
