#!/usr/bin/env python3
"""Catalog sweep: find signed driver packages, download them, rank the drivers.

Pipeline:
  1. query the Microsoft Update Catalog across vendors and utility keywords
  2. dedupe packages, rank by recency and title
  3. download the top N, expand with expand.exe
  4. scan every .sys inside, keep the ones with interesting imports
  5. rank by primitive, exposed device, recency, and blocklist state

Everything is Microsoft-signed by definition of the catalog, so none of it is
cross-signed; the blocklist check is the remaining HVCI gate. Nothing is loaded
or executed.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import tomllib

import catalog
import drvhunt
import ioctls

ROOT = os.path.dirname(os.path.abspath(__file__))
DEFAULT_OUT = os.path.join(ROOT, "corpus", "sweep")
DEFAULT_CACHE = os.path.join(ROOT, "corpus", "sweep.json")
DEFAULT_CONFIG = os.path.join(ROOT, "drvhunt.toml")

WEIGHTS = {"section-map": 30, "mmmapio": 50, "phys-ranges": 25,
           "process": 15, "msr": 10}

# packages whose title says camera/audio/firmware rarely contain a .sys worth
# reading; they are big downloads and crowd out utility drivers
BAD_TITLE = re.compile(
    r"camera|webcam|audio|sound|bios|firmware|printer|scanner|modem|bluetooth",
    re.I)

INTERESTING = (drvhunt.SECTION_MAP | drvhunt.PHYS_MAP | drvhunt.PHYS_RANGES
               | drvhunt.PROCESS_OPS | drvhunt.MSR)

MAX_DRIVER = 64 * 1024 * 1024
MAX_DISASM = 8 * 1024 * 1024
MAX_PACKAGE_MB = 60


def age_points(built):
    if not built:
        return 0
    when = datetime.datetime.fromtimestamp(built, datetime.timezone.utc)
    days = (datetime.datetime.now(datetime.timezone.utc) - when).days
    if days <= 365:
        return 30
    if days <= 730:
        return 20
    if days <= 1460:
        return 10
    return 0


def size_mb(text):
    match = re.match(r"([\d.]+)\s*(KB|MB|GB)", text or "")
    if not match:
        return 0.0
    value = float(match.group(1))
    unit = match.group(2)
    if unit == "KB":
        return value / 1024
    if unit == "GB":
        return value * 1024
    return value


def vendor_key(title):
    first = title.split()[0].lower() if title.split() else title.lower()
    return first.strip(".,()")


def driver_rows(folder, title, block_hashes, block_names, lol_hashes):
    rows = []
    for root, _dirs, files in os.walk(folder):
        for name in files:
            if not name.lower().endswith(".sys"):
                continue
            path = os.path.join(root, name)
            size = os.path.getsize(path)
            if size > MAX_DRIVER:
                continue
            try:
                info = drvhunt.read_pe(path)
            except OSError:
                continue
            flags = drvhunt.classify(info["imports"])
            names = {n for _, n, _ in info["imports"]}
            gate = "SYSTEM" if {"ZwOpenProcessTokenEx", "RtlEqualSid"} <= names else "none"
            if not flags:
                continue
            digest = hashlib.sha256(info["raw"]).hexdigest().upper()
            apis = sorted({n for _, n, _ in info["imports"] if n in INTERESTING})
            link = any(n == "IoCreateSymbolicLink" for _, n, _ in info["imports"])
            devices = drvhunt.device_names(info["raw"])
            physical = any("PhysicalMemory" in d for d in devices)
            codes = 0
            if size <= MAX_DISASM:
                cluster, _err = ioctls.scan(path)
                if cluster:
                    codes = len(cluster["codes"])
            score = sum(WEIGHTS[f] for f in flags)
            score += age_points(info.get("built", 0))
            if physical:
                score += 40
            if link:
                score += 15
            score += min(24, codes * 3)
            if "mmmapio" in flags and "section-map" in flags:
                score += 20
            blocked = digest in block_hashes or name.lower() in block_names
            if blocked:
                score -= 1000
            if digest in lol_hashes:
                score -= 60
            if gate == "SYSTEM":
                score -= 25
            rows.append({
                "name": name, "path": path, "sha256": digest,
                "flags": flags, "apis": apis, "devices": devices,
                "built": info.get("built", 0), "score": score,
                "ms": blocked, "lol": digest in lol_hashes,
                "codes": codes, "link": link, "gate": gate,
                "package": title,
            })
    return rows


def collect(queries, pages, log=print):
    entries = {}
    for query in queries:
        try:
            found = catalog.search(query, pages)
        except OSError as exc:
            log(f"search {query!r}: {exc}")
            continue
        for row in found:
            if "driver" not in row["classification"].lower():
                continue
            if BAD_TITLE.search(row["title"]):
                continue
            if size_mb(row.get("size")) > MAX_PACKAGE_MB:
                continue
            entries.setdefault((row["title"].lower(), row["version"]), row)
    return list(entries.values())


def pick(entries, limit):
    ranked = sorted(entries, key=lambda r: r["score"], reverse=True)
    picked = []
    per_vendor = {}
    for row in ranked:
        key = vendor_key(row["title"])
        if per_vendor.get(key, 0) >= 2:
            continue
        per_vendor[key] = per_vendor.get(key, 0) + 1
        picked.append(row)
        if len(picked) >= limit:
            break
    return picked


def load_config(path=None):
    path = path or DEFAULT_CONFIG
    if not os.path.exists(path):
        return {}
    with open(path, "rb") as handle:
        return tomllib.load(handle)


def config_value(config, section, key, default=None):
    return (config.get(section) or {}).get(key, default)


def load_queries(path):
    terms = []
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#"):
            terms.append(line)
    return terms


def load_catalog(path):
    rows = json.load(open(path, encoding="utf-8"))
    for row in rows:
        row.setdefault("classification", "Drivers")
        row.setdefault("score", catalog.score(row))
    return rows


def run(queries=None, pages=1, download=8, out=DEFAULT_OUT,
        blocklist=None, loldrivers=None, log=print, catalog_path=None):
    if catalog_path:
        entries = load_catalog(catalog_path)
    elif queries:
        entries = collect(queries, pages, log)
    else:
        raise SystemExit("no catalog: pass --query, --queries FILE or --catalog FILE")
    picked = pick(entries, download)
    log(f"{len(entries)} packages, downloading {len(picked)}")

    block_hashes, block_names = drvhunt.load_blocklist(
        blocklist or os.path.join(ROOT, "corpus", "DriverPolicy_Enforced.xml"))
    lol_hashes = drvhunt.load_loldrivers(
        loldrivers or os.path.join(ROOT, "corpus", "loldrivers.csv"))

    drivers = []
    seen = set()
    for index, row in enumerate(picked, 1):
        folder = os.path.join(out, row["id"])
        marker = os.path.join(folder, ".done")
        try:
            if not os.path.exists(marker):
                catalog.download(row["id"], folder)
                open(marker, "w").write("1")
        except (OSError, SystemExit) as exc:
            log(f"[{index}] {row['title'][:60]}: {exc}")
            continue
        for driver in driver_rows(folder, row["title"], block_hashes,
                                  block_names, lol_hashes):
            key = (driver["name"].lower(), driver["built"])
            if key in seen:
                continue
            seen.add(key)
            driver["update_id"] = row["id"]
            drivers.append(driver)
        log(f"[{index}/{len(picked)}] {row['title'][:70]}")

    drivers.sort(key=lambda r: r["score"], reverse=True)
    return drivers


def format_rows(drivers):
    lines = [f"{len(drivers)} drivers with dangerous imports", ""]
    for r in drivers:
        stamp = "-"
        if r["built"]:
            stamp = datetime.datetime.fromtimestamp(
                r["built"], datetime.timezone.utc).strftime("%Y-%m-%d")
        state = "MS" if r["ms"] else ("LOL" if r["lol"] else "clean")
        lines.append(f"{r['score']:4} {state:5} {stamp}  "
                     f"{','.join(r['flags']):24} {r['name']}")
        lines.append(f"      {r['package'][:70]}")
        lines.append(f"      apis: {', '.join(r['apis'])}")
        lines.append(f"      gate: {r.get('gate', '?')}")
        if r["codes"] or r["link"]:
            lines.append(f"      ioctl codes: {r['codes']}  symbolic link: "
                         f"{int(r['link'])}")
        physical = [d for d in r["devices"] if "PhysicalMemory" in d]
        if physical:
            lines.append(f"      physical device: {', '.join(physical)}")
    return lines


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=None,
                    help="toml config; defaults to drvhunt.toml next to this file")
    ap.add_argument("--query", action="append", default=None,
                    help="catalog search term, repeatable")
    ap.add_argument("--queries", default=None,
                    help="file with one search term per line")
    ap.add_argument("--catalog", default=None,
                    help="prebuilt catalog json; skips searching entirely")
    ap.add_argument("--pages", type=int, default=None)
    ap.add_argument("--download", type=int, default=None,
                    help="packages to download and scan")
    ap.add_argument("--out", default=None)
    ap.add_argument("--save", default=None,
                    help="write results as json")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    config = load_config(args.config)
    queries = args.query or None
    if queries is None:
        queries = config_value(config, "catalog", "queries")
    queries_file = args.queries or config_value(config, "catalog", "queries_file")
    if queries_file:
        queries = (queries or []) + load_queries(queries_file)

    catalog_path = args.catalog or config_value(config, "catalog", "catalog_file")
    pages = args.pages if args.pages is not None else config_value(
        config, "catalog", "pages", 1)
    download = args.download if args.download is not None else config_value(
        config, "sweep", "download", 8)
    out = args.out or config_value(config, "sweep", "out", DEFAULT_OUT)
    blocklist = config_value(config, "paths", "blocklist")
    loldrivers = config_value(config, "paths", "loldrivers")

    drivers = run(queries, pages, download, out,
                  blocklist=blocklist, loldrivers=loldrivers,
                  catalog_path=catalog_path)
    if args.save or args.json:
        text = json.dumps(drivers, indent=1)
        if args.save:
            os.makedirs(os.path.dirname(os.path.abspath(args.save)), exist_ok=True)
            open(args.save, "w", encoding="utf-8", newline="\n").write(text)
        if args.json:
            print(text)
            return
    print("\n".join(format_rows(drivers)))


if __name__ == "__main__":
    main()
