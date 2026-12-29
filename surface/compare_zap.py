#!/usr/bin/env python3
"""
compare_zap.py - compare OWASP ZAP's discovered URLs with your mapper's endpoints.csv

Usage:
    py compare_zap.py zap_urls.txt report/endpoints.csv

The ZAP file can be any text/CSV export that contains full URLs
(Export > Export URLs..., or the Export button on the Spider tab).
Writes comparison.csv and comparison.md and prints a summary.
"""

import csv
import re
import sys
from urllib.parse import urlparse

URL_RE = re.compile(r'https?://[^\s,"\'<>]+')
VALID = {"public", "requires-auth", "exists-other-method", "other"}


def norm(path):
    path = path.split("?")[0].split("#")[0]
    path = re.sub(r"/\d+(?=/|$)", "/{id}", path)
    if len(path) > 1:
        path = path.rstrip("/")
    return path


def is_api(path):
    return path.startswith("/api") or path.startswith("/rest")


def main():
    if len(sys.argv) != 3:
        sys.exit("Usage: py compare_zap.py zap_urls.txt report/endpoints.csv")
    zap_file, csv_file = sys.argv[1], sys.argv[2]

    with open(zap_file, encoding="utf-8", errors="ignore") as f:
        text = f.read()
    zap_all = set()
    for url in URL_RE.findall(text):
        p = urlparse(url)
        if p.path:
            zap_all.add(norm(p.path))
    zap_api = {p for p in zap_all if is_api(p)}

    mapper_all, mapper_valid = set(), set()
    with open(csv_file, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row.get("source") == "js-template":
                continue                      # id-based rows are a hand-over aid, not a separate endpoint
            p = norm(row["path"])
            mapper_all.add(p)
            access = row.get("access_anon")
            # "no-get-route" from the app's own JavaScript is a real endpoint for another method;
            # the same label on a guessed path is not evidence of anything.
            if access in VALID or (access == "no-get-route" and row.get("source") == "js"):
                mapper_valid.add(p)

    both = sorted(zap_api & mapper_valid)
    only_mapper = sorted(mapper_valid - zap_api)
    only_zap = sorted(zap_api - mapper_valid)
    zap_other = sorted(zap_all - zap_api)

    rows = ([("found-by-both", p) for p in both]
            + [("only-mapper", p) for p in only_mapper]
            + [("only-zap", p) for p in only_zap])
    with open("comparison.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["result", "path"])
        w.writerows(rows)

    md = ["# Mapper vs ZAP (API endpoints: /api and /rest)", "",
          "| Result | Count |", "|---|---|",
          "| Found by both | %d |" % len(both),
          "| Only my mapper | %d |" % len(only_mapper),
          "| Only ZAP | %d |" % len(only_zap),
          "", "ZAP also found %d non-API paths (pages, static files, /ftp, etc.)." % len(zap_other),
          "My mapper listed %d valid API endpoints in total." % len(mapper_valid)]
    with open("comparison.md", "w", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")

    print("==== MAPPER vs ZAP (API endpoints) ====")
    print("Mapper valid endpoints : %d" % len(mapper_valid))
    print("ZAP API URLs           : %d" % len(zap_api))
    print("Found by both          : %d" % len(both))
    print("Only my mapper         : %d" % len(only_mapper))
    print("Only ZAP               : %d" % len(only_zap))
    print("ZAP non-API paths      : %d" % len(zap_other))
    for title, items in (("ONLY MAPPER", only_mapper), ("ONLY ZAP", only_zap)):
        print("\n--- %s (first 25) ---" % title)
        for p in items[:25]:
            print("  " + p)
    print("\nSaved comparison.csv and comparison.md")


if __name__ == "__main__":
    main()
