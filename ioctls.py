"""Stage 3: locate IOCTL dispatch by clustering CTL_CODE-shaped constants.

No MajorFunction table guessing. The dispatcher is where the driver compares
(or subtracts) the control codes, so find those instructions and group them by
proximity. The densest group is the dispatch.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

import drvhunt


def _sections(data):
    import struct
    e = struct.unpack_from("<I", data, 0x3C)[0]
    coff = e + 4
    n = struct.unpack_from("<H", data, coff + 2)[0]
    osz = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    base = struct.unpack_from("<Q", data, opt + 24)[0] if magic == 0x20B else struct.unpack_from("<I", data, opt + 28)[0]
    sec = opt + osz
    out = []
    for i in range(n):
        o = sec + i * 40
        name = data[o:o + 8].rstrip(b"\0").decode("latin1", "replace")
        vs, va, rs, rp = struct.unpack_from("<IIII", data, o + 8)
        out.append((name, va, vs, rs, rp))
    return base, out


def _ctl(imm):
    return 0x80000000 <= imm <= 0x80FFFFFF or 0x00020000 <= imm <= 0x003FFFFF


def scan(path):
    data = open(path, "rb").read()
    base, sections = _sections(data)
    text = next((s for s in sections if s[0] == ".text"), None)
    if not text:
        return None, "no .text section"
    _, va, vsize, raw_size, raw_ptr = text
    blob = data[raw_ptr:raw_ptr + raw_size]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(blob, base + va))

    hits = []
    for ins in insns:
        if len(ins.operands) == 2 and ins.operands[1].type == X86_OP_IMM:
            value = ins.operands[1].imm & 0xFFFFFFFF
            if _ctl(value) and ins.mnemonic in ("cmp", "sub"):
                hits.append((ins.address, value, ins.mnemonic))
    if not hits:
        return None, "no IOCTL-shaped constants"

    hits.sort()
    groups = []
    for addr, value, kind in hits:
        if groups and addr - groups[-1]["end"] <= 0x300:
            group = groups[-1]
            group["end"] = addr
            group["codes"].add(value)
            group["kinds"].add(kind)
        else:
            groups.append({"start": addr, "end": addr, "codes": {value}, "kinds": {kind}})
    groups.sort(key=lambda g: len(g["codes"]), reverse=True)
    best = groups[0]

    table = False
    for ins in insns:
        if not (best["start"] <= ins.address < best["end"] + 0x300):
            continue
        if (ins.mnemonic == "jmp" and ins.operands and ins.operands[0].type == X86_OP_MEM
                and ins.operands[0].mem.index != 0):
            table = True
            break

    return {
        "start": best["start"],
        "codes": sorted(best["codes"]),
        "kinds": sorted(best["kinds"]),
        "table": table,
        "groups": len(groups),
        "hits": len(hits),
    }, None


