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
import json
import os
import re
import sys

import catalog
import drvhunt
import ioctls

ROOT = os.path.dirname(os.path.abspath(__file__))
DEFAULT_OUT = os.path.join(ROOT, "corpus", "sweep")

VENDORS = [
    "asus", "msi", "gigabyte", "asrock", "razer", "corsair", "nzxt", "evga",
    "logitech", "steelseries", "thermaltake", "cooler master", "sapphire",
    "zotac", "palit", "acer", "dell", "lenovo", "samsung", "realtek",
]

QUERIES = VENDORS + catalog.SCENES

WEIGHTS = {"section-map": 30, "mmmapio": 50, "phys-ranges": 25,
           "process": 15, "msr": 10}

# packages whose title says camera/audio/firmware rarely contain a .sys worth
# reading; they are big downloads and crowd out utility drivers
BAD_TITLE = re.compile(
    r"camera|webcam|audio|sound|bios|firmware|printer|scanner|modem|bluetooth",
    re.I)

INTERESTING = (drvhunt.SECTION_MAP | drvhunt.PHYS_MAP | drvhunt.PHYS_RANGES
               | drvhunt.PROCESS_OPS | drvhunt.MSR)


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
            if os.path.getsize(path) > 64 * 1024 * 1024:
                continue
            try:
                info = drvhunt.read_pe(path)
            except OSError:
                continue
            flags = drvhunt.classify(info["imports"])
            if not flags:
                continue
            digest = __import__("hashlib").sha256(info["raw"]).hexdigest().upper()
            apis = sorted({n for _, n, _ in info["imports"] if n in INTERESTING})
            link = any(n == "IoCreateSymbolicLink" for _, n, _ in info["imports"])
            devices = drvhunt.device_names(info["raw"])
            physical = any("PhysicalMemory" in d for d in devices)
            cluster, _err = ioctls.scan(path)
            codes = len(cluster["codes"]) if cluster else 0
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
            rows.append({
                "name": name, "path": path, "sha256": digest,
                "flags": flags, "apis": apis, "devices": devices,
                "built": info.get("built", 0), "score": score,
                "ms": blocked, "lol": digest in lol_hashes,
                "codes": codes, "link": link,
                "package": title,
            })
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--query", action="append", default=None,
                    help="catalog search term, repeatable")
    ap.add_argument("--pages", type=int, default=1)
    ap.add_argument("--download", type=int, default=8,
                    help="packages to download and scan")
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    queries = args.query or QUERIES
    entries = {}
    for query in queries:
        try:
            found = catalog.search(query, args.pages)
        except OSError as exc:
            print(f"search {query!r}: {exc}", file=sys.stderr)
            continue
        for row in found:
            if "driver" not in row["classification"].lower():
                continue
            if BAD_TITLE.search(row["title"]):
                continue
            entries.setdefault((row["title"].lower(), row["version"]), row)

    ranked = sorted(entries.values(), key=lambda r: r["score"], reverse=True)
    picked = []
    per_vendor = {}
    for row in ranked:
        key = vendor_key(row["title"])
        if per_vendor.get(key, 0) >= 2:
            continue
        per_vendor[key] = per_vendor.get(key, 0) + 1
        picked.append(row)
        if len(picked) >= args.download:
            break
    print(f"{len(entries)} packages, downloading {len(picked)}")

    block_hashes, block_names = drvhunt.load_blocklist(
        os.path.join(ROOT, "corpus", "DriverPolicy_Enforced.xml"))
    lol_path = os.path.join(ROOT, "corpus", "loldrivers.csv")
    lol_hashes = drvhunt.load_loldrivers(lol_path)

    drivers = []
    seen = set()
    for index, row in enumerate(picked, 1):
        folder = os.path.join(args.out, row["id"])
        marker = os.path.join(folder, ".done")
        try:
            if not os.path.exists(marker):
                catalog.download(row["id"], folder)
                open(marker, "w").write("1")
        except (OSError, SystemExit) as exc:
            print(f"[{index}] {row['title'][:60]}: {exc}", file=sys.stderr)
            continue
        for driver in driver_rows(folder, row["title"], block_hashes,
                                  block_names, lol_hashes):
            key = (driver["name"].lower(), driver["built"])
            if key in seen:
                continue
            seen.add(key)
            driver["update_id"] = row["id"]
            drivers.append(driver)
        print(f"[{index}/{len(picked)}] {row['title'][:70]}")

    drivers.sort(key=lambda r: r["score"], reverse=True)
    if args.json:
        print(json.dumps(drivers, indent=1))
        return

    print()
    print(f"{len(drivers)} drivers with dangerous imports")
    for r in drivers:
        stamp = "-"
        if r["built"]:
            stamp = datetime.datetime.fromtimestamp(
                r["built"], datetime.timezone.utc).strftime("%Y-%m-%d")
        state = "MS" if r["ms"] else ("LOL" if r["lol"] else "clean")
        devices = ", ".join(d for d in r["devices"] if "PhysicalMemory" in d)
        print(f"{r['score']:4} {state:5} {stamp}  {','.join(r['flags']):24} "
              f"{r['name']}")
        print(f"      {r['package'][:70]}")
        print(f"      apis: {', '.join(r['apis'])}")
        if r["codes"] or r["link"]:
            print(f"      ioctl codes: {r['codes']}  symbolic link: "
                  f"{int(r['link'])}")
        if devices:
            print(f"      physical device: {devices}")


if __name__ == "__main__":
    main()
