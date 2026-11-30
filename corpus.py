#!/usr/bin/env python3
"""Fetch and scan driver corpora.

Sources:
  namazso   github.com/namazso/physmem_drivers - signed drivers with physical
            memory primitives, one file per build. ~130 files, ~40 families.
  loldrivers www.loldrivers.io - hash feed of drivers known to be abused.
  blocklist Microsoft vulnerable driver blocklist (zip inside the aka.ms link).
  catalog   Microsoft Update Catalog search results (see catalog.py).

Everything lands under corpus/ and is gitignored. Nothing is loaded or run.
"""
import argparse
import io
import os
import subprocess
import sys
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(ROOT, "corpus")
NAMAZSO = os.path.join(CACHE, "namazso")
LOL_JSON = os.path.join(CACHE, "loldrivers.json")
BLOCK_ZIP = os.path.join(CACHE, "blocklist.zip")
BLOCK_XML = os.path.join(CACHE, "DriverPolicy_Enforced.xml")

BLOCKLIST_URL = "https://aka.ms/VulnerableDriverBlockList"
LOLDRIVERS_URL = "https://www.loldrivers.io/api/drivers.json"


def run(argv, **kwargs):
    return subprocess.run(argv, **kwargs)


def fetch_namazso():
    os.makedirs(CACHE, exist_ok=True)
    if os.path.isdir(os.path.join(NAMAZSO, ".git")):
        run(["git", "-C", NAMAZSO, "pull", "--ff-only", "--depth", "1"])
    else:
        run(["git", "clone", "--depth", "1",
             "https://github.com/namazso/physmem_drivers", NAMAZSO])


def fetch_loldrivers():
    os.makedirs(CACHE, exist_ok=True)
    request = urllib.request.Request(LOLDRIVERS_URL, headers={"User-Agent": "drvhunt"})
    with urllib.request.urlopen(request, timeout=120) as response:
        data = response.read()
    open(LOL_JSON, "wb").write(data)
    print(f"loldrivers: {len(data)} bytes")


def fetch_blocklist():
    os.makedirs(CACHE, exist_ok=True)
    request = urllib.request.Request(BLOCKLIST_URL, headers={"User-Agent": "drvhunt"})
    with urllib.request.urlopen(request, timeout=120) as response:
        data = response.read()
    open(BLOCK_ZIP, "wb").write(data)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = [n for n in archive.namelist() if n.lower().endswith(".xml")]
        if not names:
            raise SystemExit("blocklist zip has no xml")
        open(BLOCK_XML, "wb").write(archive.read(names[0]))
    print(f"blocklist: {len(data)} bytes, {names[0]}")


def loldrivers_csv():
    """Flatten the json feed to the sha256 list drvhunt consumes."""
    import csv
    import json

    if not os.path.exists(LOL_JSON):
        return None
    records = json.load(open(LOL_JSON, encoding="utf-8"))
    out = os.path.join(CACHE, "loldrivers.csv")
    with open(out, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["SHA256"])
        for record in records:
            for sample in record.get("KnownVulnerableSamples") or []:
                if sample.get("SHA256"):
                    writer.writerow([sample["SHA256"].upper()])
    return out


def cmd_update(_args):
    fetch_namazso()
    fetch_loldrivers()
    fetch_blocklist()
    print(loldrivers_csv())


def cmd_scan(args):
    target = args.target or NAMAZSO
    if not os.path.isdir(target):
        raise SystemExit(f"missing {target}; run: python corpus.py update")
    argv = [sys.executable, os.path.join(ROOT, "drvhunt.py"), target]
    if os.path.exists(BLOCK_XML):
        argv += ["--blocklist", BLOCK_XML]
    csv_path = loldrivers_csv()
    if csv_path:
        argv += ["--loldrivers", csv_path]
    if args.sort:
        argv += ["--sort", args.sort]
    if args.deep:
        argv.append("--deep")
    if args.dispatch:
        argv.append("--dispatch")
    if args.json:
        argv.append("--json")
    raise SystemExit(run(argv).returncode)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="command", required=True)

    update = sub.add_parser("update", help="fetch every corpus source")
    update.set_defaults(func=cmd_update)

    scan = sub.add_parser("scan", help="run drvhunt over the cached corpus")
    scan.add_argument("target", nargs="?", default=None)
    scan.add_argument("--deep", action="store_true")
    scan.add_argument("--dispatch", action="store_true")
    scan.add_argument("--json", action="store_true")
    scan.add_argument("--sort", choices=["tier", "date"], default="date")
    scan.set_defaults(func=cmd_scan)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
