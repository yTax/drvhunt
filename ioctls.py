"""Stage 3: recover IOCTL codes and their handlers from the dispatch.

The dispatcher reads the control code from the I/O stack location (IoControlCode
at +0x18) and branches on it. Anchor on that read, follow the register, and
record every value it is compared against through an equality branch together
with the branch target: the value is an IOCTL code and the target is its
handler. Codes hoisted into a register (`mov r,code; cmp cc,r`) and small codes
(device type 0, below any plausible constant range) are both caught this way; a
constant-range filter misses both and cannot tell an IOCTL code from any other
integer without the anchor.

Falls back to clustering CTL_CODE-shaped constants when no control-code read is
found - computed or obfuscated dispatch, where walking the jump table is the
next step.
"""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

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


def _fam(reg):
    if not reg:
        return reg
    if len(reg) > 2 and reg[-1] in "dwb" and reg[-2].isdigit():
        reg = reg[:-1]
    if len(reg) == 3 and reg[0] == "e":
        reg = "r" + reg[1:]
    return {"ax": "rax", "bx": "rbx", "cx": "rcx", "dx": "rdx", "si": "rsi",
            "di": "rdi", "bp": "rbp", "sp": "rsp"}.get(reg, reg)


_EQ = ("je", "jz", "jne", "jnz")


def _dispatch(insns):
    """Recover IOCTL code -> handler edges by anchoring on the control-code read.

    Returns (handlers, sites, table): handlers maps each code to the branch
    target (0 when it is a fall-through), sites lists the control-code reads
    that produced codes, table is set when a computed jump is seen."""
    n = len(insns)
    handlers = {}
    sites = []
    table = False
    for i, ins in enumerate(insns):
        if ins.mnemonic != "mov" or len(ins.operands) != 2:
            continue
        dst, src = ins.operands
        if not (dst.type == X86_OP_REG and src.type == X86_OP_MEM
                and src.mem.disp == 0x18 and src.mem.base != 0 and src.mem.index == 0):
            continue
        cc = {_fam(ins.reg_name(dst.reg))}   # registers holding the control code
        const = {}                           # registers holding a hoisted immediate
        found = []
        for j in range(i + 1, min(i + 600, n)):
            k = insns[j]
            mn = k.mnemonic
            if mn == "int3":
                break
            ops = k.operands
            if mn == "mov" and len(ops) == 2 and ops[0].type == X86_OP_REG:
                reg = _fam(k.reg_name(ops[0].reg))
                if ops[1].type == X86_OP_IMM:
                    const[reg] = ops[1].imm & 0xFFFFFFFF
                    cc.discard(reg)
                elif ops[1].type == X86_OP_REG and _fam(k.reg_name(ops[1].reg)) in cc:
                    cc.add(reg)
                    const.pop(reg, None)
                else:
                    cc.discard(reg)
                    const.pop(reg, None)
                continue
            if mn == "sub" and ops and ops[0].type == X86_OP_REG \
                    and _fam(k.reg_name(ops[0].reg)) in cc and ops[1].type == X86_OP_IMM:
                table = True   # rebased to an index; a jump table follows
                break
            if mn == "jmp" and ops and ops[0].type == X86_OP_MEM \
                    and ops[0].mem.index != 0 and _fam(k.reg_name(ops[0].mem.index)) in cc:
                table = True
                continue
            if mn == "cmp" and len(ops) == 2 and ops[0].type == X86_OP_REG \
                    and _fam(k.reg_name(ops[0].reg)) in cc:
                nxt = insns[j + 1] if j + 1 < n else None
                if not (nxt and nxt.mnemonic in _EQ and nxt.operands
                        and nxt.operands[0].type == X86_OP_IMM):
                    continue   # a bound (ja/jb) or other test, not an IOCTL compare
                if ops[1].type == X86_OP_IMM:
                    code = ops[1].imm & 0xFFFFFFFF
                elif ops[1].type == X86_OP_REG and _fam(k.reg_name(ops[1].reg)) in const:
                    code = const[_fam(k.reg_name(ops[1].reg))]
                else:
                    continue
                if code == 0:
                    continue
                if nxt.mnemonic in ("je", "jz"):
                    target = nxt.operands[0].imm
                else:
                    target = insns[j + 2].address if j + 2 < n else 0
                handlers.setdefault(code, target)
                found.append(code)
        if found:
            sites.append(ins.address)
    return handlers, sites, table


def _cluster(insns):
    """Fallback: group CTL_CODE-shaped constants by proximity, densest wins."""
    hits = []
    for ins in insns:
        if len(ins.operands) == 2 and ins.operands[1].type == X86_OP_IMM:
            value = ins.operands[1].imm & 0xFFFFFFFF
            if _ctl(value) and ins.mnemonic in ("cmp", "sub"):
                hits.append((ins.address, value, ins.mnemonic))
    if not hits:
        return None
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
    table = any(ins.mnemonic == "jmp" and ins.operands and ins.operands[0].type == X86_OP_MEM
                and ins.operands[0].mem.index != 0
                and best["start"] <= ins.address < best["end"] + 0x300 for ins in insns)
    return {"start": best["start"], "codes": sorted(best["codes"]),
            "kinds": sorted(best["kinds"]), "table": table,
            "groups": len(groups), "hits": len(hits), "handlers": {}}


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

    handlers, sites, table = _dispatch(insns)
    if handlers:
        codes = sorted(handlers)
        return {"start": sites[0], "codes": codes,
                "handlers": {c: handlers[c] for c in codes},
                "kinds": ["dispatch"], "table": table,
                "groups": len(sites), "hits": len(codes)}, None

    clustered = _cluster(insns)
    if clustered:
        return clustered, None
    return None, "no control-code dispatch or IOCTL-shaped constants"
