#!/usr/bin/env python3
"""Microsoft Update Catalog skim: find driver packages worth looking at.

Queries the public catalog, parses the result table, and scores each entry by
recency and by whether the title looks like a user-facing utility driver
(RGB, fan, thermal, overclock, peripherals) rather than core chipset plumbing.

Searching only reads the result page. `--get UPDATE_ID` downloads one package
and expands it with expand.exe.
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request

BASE = "https://www.catalog.update.microsoft.com/Search.aspx?q="

KEYWORDS = {
    "rgb": 8, "led": 6, "fan": 6, "thermal": 6, "sensor": 4, "overclock": 8,
    "tuner": 7, "benchmark": 5, "utility": 4, "gaming": 6,
    "system": 6, "chipset": 2, "controller": 3, "usb": 2,
    # INF-only package classes: they win on recency and ship no .sys
    "monitor": -25, "keyboard": -10, "mouse": -10, "display": -8,
    "hidclass": -12, "audio": -15,
}

VENDORS = {
    "asus": 6, "msi": 6, "gigabyte": 6, "asrock": 5, "razer": 6, "corsair": 6,
    "nzxt": 6, "logitech": 5, "steelseries": 5, "thermaltake": 5,
    "cooler master": 4, "sapphire": 6, "evga": 5, "zotac": 4, "palit": 4,
    "acer": 4, "dell": 4, "hp": 4, "lenovo": 4, "samsung": 3, "realtek": 3,
    "intel": 2, "amd": 2, "nvidia": 2,
}

SCENES = [
    "rgb",
    "fan control",
    "thermal",
    "overclock",
    "gaming keyboard",
    "gaming mouse",
    "motherboard utility",
    "water cooler",
    "lcd display",
]

ROW = re.compile(r'<tr id="([0-9a-f-]{36})_R\d+"')
CELL = r'id="{guid}_C{col}_R\d+"[^>]*>(.*?)</td>'
LINK = re.compile(r"goToDetails\(\"([0-9a-f-]{36})\"\)")


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(request, timeout=40) as response:
        return response.read().decode("utf-8", "replace")


def strip_tags(value):
    text = re.sub(r"<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", text).strip()


def parse_rows(html_text):
    rows = []
    for match in ROW.finditer(html_text):
        guid = match.group(1)
        start = match.start()
        end = html_text.find("</tr>", start)
        if end < 0:
            continue
        chunk = html_text[start:end]
        cells = {}
        for col in range(8):
            cell = re.search(CELL.format(guid=guid, col=col), chunk, re.S)
            cells[col] = strip_tags(cell.group(1)) if cell else ""
        link = re.search(r'>([^<]{3,})</a>', chunk)
        title = strip_tags(link.group(1)) if link else cells.get(1, "")
        rows.append({
            "id": guid,
            "title": title,
            "products": cells.get(2, ""),
            "classification": cells.get(3, ""),
            "date": cells.get(4, ""),
            "version": cells.get(5, ""),
            "size": cells.get(6, ""),
        })
    return rows


def age_days(date_text):
    for fmt in ("%m/%d/%Y", "%m/%d/%y"):
        try:
            date = datetime.datetime.strptime(date_text, fmt)
            return (datetime.datetime.now() - date).days
        except ValueError:
            continue
    return 9999


def score(row):
    title = row["title"].lower()
    point = 0
    age = age_days(row["date"])
    if age <= 30:
        point += 50
    elif age <= 90:
        point += 40
    elif age <= 180:
        point += 30
    elif age <= 365:
        point += 20
    else:
        point += 5

    keywords = 0
    for word, weight in KEYWORDS.items():
        if word in title:
            keywords = min(30, keywords + weight)
    point += keywords

    vendors = 0
    for word, weight in VENDORS.items():
        if word in title:
            vendors = min(15, vendors + weight)
    point += vendors

    if "drivers" in row["classification"].lower():
        point += 5
    if "security" in row["classification"].lower() or "definition" in title:
        point -= 40
    return point


def search(query, pages):
    rows = []
    for page in range(1, pages + 1):
        url = BASE + urllib.parse.quote(query) + "&p=" + str(page)
        try:
            html_text = fetch(url)
        except OSError as exc:
            print(f"fetch failed: {exc}", file=sys.stderr)
            break
        page_rows = parse_rows(html_text)
        if not page_rows:
            break
        rows.extend(page_rows)
    unique = {}
    for row in rows:
        key = (row["title"].lower(), row["version"], row["date"])
        unique.setdefault(key, row)
    rows = list(unique.values())

    for row in rows:
        row["score"] = score(row)
    rows.sort(key=lambda r: r["score"], reverse=True)
    return rows


def download(update_id, outdir):
    payload = urllib.parse.urlencode({
        "updateIDs": json.dumps([{
            "size": 0, "updateID": update_id, "uidInfo": update_id,
        }]),
        "updateIDsBlockedForImport": "",
        "wsusApiPresent": "",
        "contentImport": "",
        "sku": "",
        "serverName": "",
        "ssl": "",
        "portNumber": "",
        "version": "",
    }).encode()
    request = urllib.request.Request(
        "https://www.catalog.update.microsoft.com/DownloadDialog.aspx",
        data=payload,
        headers={"User-Agent": "Mozilla/5.0",
                 "Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(request, timeout=60) as response:
        html_text = response.read().decode("utf-8", "replace")
    links = [u for u in re.findall(r'https?://[^"\'\s]+', html_text)
             if u.lower().endswith(".cab")]
    if not links:
        raise SystemExit("no cab link for that update id")

    os.makedirs(outdir, exist_ok=True)
    cab_path = os.path.join(outdir, "package.cab")
    urllib.request.urlretrieve(links[0], cab_path)
    subprocess.run(["expand.exe", cab_path, "-F:*", outdir], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.remove(cab_path)
    return outdir


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("query", nargs="?")
    ap.add_argument("--scenes", action="store_true")
    ap.add_argument("--pages", type=int, default=1)
    ap.add_argument("--top", type=int, default=20)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--get", metavar="UPDATE_ID")
    ap.add_argument("--out", default="corpus/catalog")
    args = ap.parse_args()

    if args.get:
        print(download(args.get, args.out))
        return

    queries = [args.query] if args.query else []
    if args.scenes:
        queries = SCENES
    rows = []
    for query in queries:
        rows.extend(search(query, args.pages))

    unique = {}
    for row in rows:
        unique.setdefault((row["title"].lower(), row["version"]), row)
    rows = sorted(unique.values(), key=lambda r: r["score"], reverse=True)
    if args.json:
        print(json.dumps(rows[: args.top], indent=1))
        return

    print(f"{len(rows)} entries for {args.query!r}")
    for row in rows[: args.top]:
        print(f"  {row['score']:3}  {row['date']:10}  {row['classification']:28}  {row['title']}")
        print(f"       id={row['id']}  {row['version']}  {row['size']}")


if __name__ == "__main__":
    main()


