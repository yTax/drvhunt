#!/usr/bin/env python3
"""Static triage for signed Windows drivers that expose physical memory or
other dangerous primitives. Nothing is loaded or executed.

Stage 1: walk .sys files, parse imports, flag primitives, cross-check the
         Microsoft blocklist and the LOLDrivers feed.
Stage 2 (--deep): disassemble with dumpbin, map IAT calls, and pull the
         CTL_CODE-shaped constants around calls to the dangerous APIs.
"""
import argparse
import hashlib
import os
import re
import struct
import subprocess
import sys
import glob

SECTION_MAP = {"ZwOpenSection", "ZwMapViewOfSection"}
PHYS_MAP = {"MmMapIoSpace", "MmMapIoSpaceEx", "MmMapLockedPagesSpecifyCache"}
PHYS_RANGES = {"MmGetPhysicalMemoryRanges"}
PROCESS_OPS = {"ZwTerminateProcess", "ZwOpenProcess", "PsLookupProcessByProcessId"}
MSR = {"__readmsr", "__writemsr"}
DANGEROUS = SECTION_MAP | PHYS_MAP | PHYS_RANGES


def read_pe(path):
    data = open(path, "rb").read()
    info = {"image_base": 0, "imports": [], "raw": data}
    if len(data) < 0x40 or data[:2] != b"MZ":
        return info
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        return info
    coff = e_lfanew + 4
    num_sections = struct.unpack_from("<H", data, coff + 2)[0]
    opt_size = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x20B:
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
        dir_off = opt + 112
    elif magic == 0x10B:
        image_base = struct.unpack_from("<I", data, opt + 28)[0]
        dir_off = opt + 96
    else:
        return info
    info["image_base"] = image_base

    sections = []
    sec = opt + opt_size
    for i in range(num_sections):
        o = sec + i * 40
        va = struct.unpack_from("<I", data, o + 12)[0]
        raw_size = struct.unpack_from("<I", data, o + 16)[0]
        raw_ptr = struct.unpack_from("<I", data, o + 20)[0]
        sections.append((va, raw_size, raw_ptr))

    def rva_to_off(rva):
        for va, size, ptr in sections:
            if va <= rva < va + size:
                return ptr + (rva - va)
        return None

    import_rva = struct.unpack_from("<I", data, dir_off + 8)[0]
    if not import_rva:
        return info
    off = rva_to_off(import_rva)
    if off is None:
        return info

    step = 8 if magic == 0x20B else 4
    while True:
        desc = data[off:off + 20]
        if len(desc) < 20 or desc == b"\0" * 20:
            break
        dll_rva = struct.unpack_from("<I", desc, 12)[0]
        dll = ""
        if dll_rva:
            no = rva_to_off(dll_rva)
            if no is not None:
                dll = data[no:data.find(b"\0", no)].decode("latin1", "replace")
        oft = struct.unpack_from("<I", desc, 0)[0]
        ft = struct.unpack_from("<I", desc, 16)[0]
        thunk_rva = oft or ft
        thunk_off = rva_to_off(thunk_rva) if thunk_rva else None
        names = []
        i = 0
        while thunk_off is not None and i < 4096:
            if magic == 0x20B:
                entry = struct.unpack_from("<Q", data, thunk_off)[0]
            else:
                entry = struct.unpack_from("<I", data, thunk_off)[0]
            if entry == 0:
                break
            high = 1 << (63 if magic == 0x20B else 31)
            name = None
            if not (entry & high):
                fo = rva_to_off(entry & (high - 1))
                if fo is not None:
                    end = data.find(b"\0", fo + 2)
                    name = data[fo + 2:end].decode("latin1", "replace")
            if name:
                names.append((name, image_base + ft + i * step))
            thunk_off += step
            i += 1
        if names:
            info["imports"].extend((dll, name, va) for name, va in names)
        off += 20
        if len(info["imports"]) > 20000:
            break
    return info


def classify(imports):
    names = {n for _, n, _ in imports}
    flags = []
    if SECTION_MAP & names:
        flags.append("section-map")
    if PHYS_MAP & names:
        flags.append("mmmapio")
    if PHYS_RANGES & names:
        flags.append("phys-ranges")
    if PROCESS_OPS & names:
        flags.append("process")
    if MSR & names:
        flags.append("msr")
    return flags


def load_blocklist(path):
    hashes, names = set(), set()
    if not path or not os.path.exists(path):
        return hashes, names
    text = open(path, encoding="utf-8", errors="replace").read()
    for m in re.finditer(r'Hash="([0-9A-Fa-f]{32,64})"', text):
        hashes.add(m.group(1).upper())
    for m in re.finditer(r'FileName="([^"]+)"', text):
        names.add(m.group(1).lower())
    return hashes, names


def load_loldrivers(path):
    hashes = set()
    if not path or not os.path.exists(path):
        return hashes
    text = open(path, encoding="utf-8", errors="replace").read()
    for h in re.findall(r"\b[0-9a-fA-F]{64}\b", text):
        hashes.add(h.upper())
    return hashes


def guess_dumpbin():
    env = os.environ.get("DRVHUNT_DUMPBIN")
    if env and os.path.exists(env):
        return env
    patterns = [
        r"C:\Program Files\Microsoft Visual Studio\2022\*\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe",
        r"C:\Program Files (x86)\Microsoft Visual Studio\2019\*\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe",
    ]
    for p in patterns:
        hits = glob.glob(p)
        if hits:
            return hits[0]
    return "dumpbin"


def deep_scan(path, dumpbin, max_size=8 * 1024 * 1024):
    if os.path.getsize(path) > max_size:
        return None, "too large for stage 2"
    try:
        out = subprocess.check_output([dumpbin, "/disasm", path], stderr=subprocess.STDOUT)
    except (OSError, subprocess.CalledProcessError) as exc:
        return None, f"dumpbin failed: {exc}"
    text = out.decode("latin1", "replace").splitlines()

    info = read_pe(path)
    iat = {va: name for _, name, va in info["imports"]}
    calls = []   # (addr, api)
    cmps = []    # (addr, value)
    for line in text:
        s = line.strip()
        if "call" in s:
            m = re.search(r"call\s+qword ptr \[([0-9A-F]+)h\]", s, re.I)
            if m:
                api = iat.get(int(m.group(1), 16))
                if api:
                    addr = int(s.split(":")[0], 16)
                    calls.append((addr, api))
        if re.match(r"^[0-9A-F]+:", s):
            m = re.search(r"\bcmp\s+\w+,\s*([0-9A-F]+)h\s*$", s, re.I)
            if m:
                value = int(m.group(1), 16)
                if 0x80000000 <= value <= 0x80FFFFFF or 0x00020000 <= value <= 0x003FFFFF:
                    cmps.append((int(s.split(":")[0], 16), value))

    ioctls = set()
    for call_addr, api in calls:
        if api not in DANGEROUS:
            continue
        for cmp_addr, value in cmps:
            if abs(cmp_addr - call_addr) <= 0x800:
                ioctls.add(value)

    used = {api for _, api in calls if api in DANGEROUS}
    return {"apis": sorted(used), "ioctls": sorted(ioctls),
            "all": sorted({v for _, v in cmps})}, None


def dispatch_scan(path, dumpbin, max_size=8 * 1024 * 1024):
    """Find the IRP_MJ_DEVICE_CONTROL handler and list IOCTL-shaped constants
    and jump-table dispatches inside it."""
    if os.path.getsize(path) > max_size:
        return None, "too large for stage 3"
    try:
        out = subprocess.check_output([dumpbin, "/disasm", path], stderr=subprocess.STDOUT)
    except (OSError, subprocess.CalledProcessError) as exc:
        return None, f"dumpbin failed: {exc}"
    lines = out.decode("latin1", "replace").splitlines()
    info_base = read_pe(path)["image_base"]

    # DriverObject->MajorFunction[14] == +0x70. Look for a store to it and
    # resolve the source register from a nearby lea.
    handler = None
    for i, line in enumerate(lines):
        m = re.search(r"mov\s+qword ptr \[(\w+)\+70h\],\s*(\w+)", line, re.I)
        if not m:
            continue
        src = m.group(2)
        for j in range(i - 1, max(0, i - 200), -1):
            lm = re.search(r"lea\s+" + re.escape(src) + r",\[([0-9A-F]+)h\]", lines[j], re.I)
            if lm:
                candidate = int(lm.group(1), 16)
                if info_base <= candidate < info_base + 0x400000:
                    handler = candidate
                    break
        if handler:
            break
    if not handler:
        return None, "no MajorFunction[14] store found"

    lo, hi = handler, handler + 0x800
    cmps, tables = set(), []
    for line in lines:
        s = line.strip()
        m = re.match(r"([0-9A-F]+):", s)
        if not m:
            continue
        addr = int(m.group(1), 16)
        if not (lo <= addr <= hi):
            continue
        cm = re.search(r"\bcmp\s+\w+,\s*([0-9A-F]+)h\s*$", s, re.I)
        if cm:
            value = int(cm.group(1), 16)
            if 0x80000000 <= value <= 0x80FFFFFF or 0x00020000 <= value <= 0x003FFFFF:
                cmps.add(value)
        if re.search(r"jmp\s+qword ptr \[", s, re.I):
            tables.append(addr)

    return {"handler": handler, "ioctls": sorted(cmps), "table_jumps": len(tables)}, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--blocklist", default="")
    ap.add_argument("--loldrivers", default="")
    ap.add_argument("--deep", action="store_true")
    ap.add_argument("--dispatch", action="store_true")
    ap.add_argument("--min-tier", choices=["section-map", "mmmapio"], default="section-map")
    args = ap.parse_args()

    block_hashes, block_names = load_blocklist(args.blocklist)
    lol_hashes = load_loldrivers(args.loldrivers)

    files = []
    if os.path.isdir(args.target):
        for root, _, names in os.walk(args.target):
            files += [os.path.join(root, n) for n in names if n.lower().endswith(".sys")]
    else:
        files.append(args.target)

    rows = []
    for path in files:
        try:
            info = read_pe(path)
        except OSError:
            continue
        flags = classify(info["imports"])
        if not flags:
            continue
        digest = hashlib.sha256(info["raw"]).hexdigest().upper()
        name = os.path.basename(path)
        rows.append({
            "path": path, "name": name, "sha256": digest, "flags": flags,
            "ms": digest in block_hashes or name.lower() in block_names,
            "lol": digest in lol_hashes,
        })

    order = {"section-map": 0, "mmmapio": 1, "phys-ranges": 2, "process": 3, "msr": 4}
    rows.sort(key=lambda r: (min(order[f] for f in r["flags"]), r["ms"], r["lol"]))

    print(f"{len(rows)} drivers with dangerous imports "
          f"(blocklist {len(block_hashes)} hashes / {len(block_names)} names, "
          f"loldrivers {len(lol_hashes)} hashes)")
    print()

    dumpbin = guess_dumpbin() if (args.deep or args.dispatch) else None
    for r in rows:
        if args.deep and args.min_tier == "section-map" and "section-map" not in r["flags"]:
            continue
        state = "MS" if r["ms"] else ("LOL" if r["lol"] else "clean")
        print(f"{state:5} {r['sha256'][:12]} {','.join(r['flags']):28} {r['name']}")
        print(f"      {r['path']}")
        if args.deep:
            detail, err = deep_scan(r["path"], dumpbin)
            if err:
                print(f"      stage2: {err}")
            elif detail and (detail["ioctls"] or detail["all"]):
                related = detail["ioctls"] or detail["all"]
                codes = " ".join(f"0x{c:08X}" for c in related[:16])
                print(f"      calls: {', '.join(detail['apis'])}")
                print(f"      ioctl candidates: {codes}")
        if args.dispatch:
            detail, err = dispatch_scan(r["path"], dumpbin)
            if err:
                print(f"      stage3: {err}")
            elif detail:
                codes = " ".join(f"0x{c:08X}" for c in detail["ioctls"][:16]) or "-"
                print(f"      dispatch handler: 0x{detail['handler']:X}  "
                      f"switch jumps: {detail['table_jumps']}")
                print(f"      ioctls in handler: {codes}")


if __name__ == "__main__":
    main()

