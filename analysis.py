#!/usr/bin/env python3
"""Provenance for drivers that import MmMapIoSpace.

Two questions about a candidate:

  gate  does the driver check the caller token before dispatching?
  map   where does the physical address argument come from?

The map answer is a short expression chain, not a verdict: a human reads it in
seconds, and a wrong verdict from a heuristic costs more than it saves.
"""
import argparse
import re

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

import drvhunt
import ioctls

TOKEN_IMPORTS = {"ZwOpenProcessTokenEx", "ZwQueryInformationToken"}
BASE_REGS = {"rsp", "rbp", "esp", "ebp"}
PARAM_REGS = {"rcx", "rdx", "r8", "r9"}


def load(path):
    data = open(path, "rb").read()
    info = drvhunt.read_pe(path)
    base, sections = ioctls._sections(data)
    text = next((s for s in sections if s[0] == ".text"), None)
    if not text:
        return None
    _, va, _vsize, raw_size, raw_ptr = text
    blob = data[raw_ptr:raw_ptr + raw_size]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    return info, list(md.disasm(blob, base + va))


def functions(insns):
    starts = []
    for i, ins in enumerate(insns):
        if ins.mnemonic == "int3":
            continue
        prev = insns[i - 1] if i else None
        if prev is None or prev.mnemonic in ("int3", "ret"):
            starts.append(i)
    starts.append(len(insns))
    return [(insns[starts[k]].address, starts[k], starts[k + 1])
            for k in range(len(starts) - 1)]


def family(name):
    if not name:
        return name
    if len(name) > 2 and name[-1] in "dwb" and name[-2].isdigit():
        name = name[:-1]
    if name.startswith("e") and len(name) == 3:
        name = "r" + name[1:]
    low = {"ax": "rax", "bx": "rbx", "cx": "rcx", "dx": "rdx",
           "si": "rsi", "di": "rdi", "bp": "rbp", "sp": "rsp"}
    return low.get(name, name)


def writes_to(ins, reg):
    if not ins.operands or ins.operands[0].type != X86_OP_REG:
        return False
    return family(ins.reg_name(ins.operands[0].reg)) == family(reg)


def iat_target(ins, iat):
    if ins.mnemonic != "call" or not ins.operands:
        return None
    op = ins.operands[0]
    if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
        return iat.get(ins.address + ins.size + op.mem.disp)
    return None


def gate(info):
    names = {n for _, n, _ in info["imports"]}
    present = sorted(TOKEN_IMPORTS & names)
    if "ZwOpenProcessTokenEx" in names and "RtlEqualSid" in names:
        return "SYSTEM", ", ".join(present + ["RtlEqualSid"])
    if "ZwOpenProcessTokenEx" in names:
        return "token", ", ".join(present)
    return "none", ""


def slot_store(insns, index, base, disp):
    for j in range(index - 1, max(index - 90, -1), -1):
        ins = insns[j]
        if ins.mnemonic == "call":
            # a call that took &slot writes the slot
            for k in range(max(j - 6, 0), j):
                prev = insns[k]
                if prev.mnemonic != "lea" or len(prev.operands) < 2:
                    continue
                if prev.operands[0].type != X86_OP_REG:
                    continue
                mem = prev.operands[1]
                if (prev.operands[1].type == X86_OP_MEM
                        and prev.reg_name(mem.mem.base) == base
                        and 0 <= disp - mem.mem.disp <= 0x80):
                    return j
            continue
        if not ins.operands or ins.operands[0].type != X86_OP_MEM:
            continue
        mem = ins.operands[0].mem
        if ins.reg_name(mem.base) == base and mem.disp == disp:
            return j
    return None


def trace_reg(insns, index, reg, depth=0):
    if depth > 4:
        return "chain too deep"
    for j in range(index - 1, max(index - 70, -1), -1):
        ins = insns[j]
        if not writes_to(ins, reg):
            continue
        return describe_write(ins, insns, j, depth + 1)
    return "parameter"


ARITH = {"add", "sub", "and", "or", "xor", "shl", "shr", "sar", "imul", "lea"}


def describe_write(ins, insns, index, depth):
    if len(ins.operands) < 2:
        return ins.mnemonic
    src = ins.operands[1]
    if (ins.mnemonic in ARITH and src.type == X86_OP_IMM
            and ins.operands[0].type == X86_OP_REG):
        dest = ins.reg_name(ins.operands[0].reg)
        prev = trace_reg(insns, index, dest, depth + 1)
        return f"{ins.mnemonic}({prev}, {src.imm:#x})"
    if src.type == X86_OP_IMM:
        return f"const {src.imm:#x}"
    if src.type == X86_OP_REG:
        return trace_reg(insns, index, ins.reg_name(src.reg), depth)
    if src.type == X86_OP_MEM:
        mem = src.mem
        base = ins.reg_name(mem.base) if mem.base else ""
        disp = f"{mem.disp:+#x}" if mem.disp else ""
        if mem.base == X86_REG_RIP:
            return f"global {ins.address + ins.size + mem.disp:#x}"
        if base in BASE_REGS:
            at = slot_store(insns, index, base, mem.disp)
            if at is None:
                return f"slot[{base}{disp}] (unwritten here)"
            store = insns[at]
            if store.mnemonic == "call":
                return f"slot[{base}{disp}] = result of call {store.address:#x}"
            if len(store.operands) > 1 and store.operands[1].type == X86_OP_REG:
                inner = trace_reg(insns, at, store.reg_name(store.operands[1].reg),
                                  depth)
                return f"slot[{base}{disp}] <- {inner}"
            return f"slot[{base}{disp}] = {store.mnemonic}"
        if family(base) in PARAM_REGS:
            if mem.disp == 0x18:
                return f"[{base}{disp}] (IRP SystemBuffer)"
            return f"[{base}{disp}] (parameter pointer)"
        origin = trace_reg(insns, index, base, depth)
        return f"[{base}{disp}] where {base} <- {origin}"
    return ins.mnemonic


def map_sites(info, insns):
    iat = {va: name for _, name, va in info["imports"]}
    funcs = functions(insns)
    sites = []
    for start, lo, hi in funcs:
        for i in range(lo, hi):
            ins = insns[i]
            if iat_target(ins, iat) != "MmMapIoSpace":
                continue
            expr = trace_reg(insns, i, "rcx")
            if "parameter" in expr:
                callers = [j for j, other in enumerate(insns)
                           if other.mnemonic == "call" and other.operands
                           and other.operands[0].type == X86_OP_IMM
                           and other.operands[0].imm == start]
                for j in callers[:2]:
                    expr += f" | caller {insns[j].address:#x} passes "
                    expr += trace_reg(insns, j, "rcx")
            has_cpuid = any(x.mnemonic in ("cpuid", "rdmsr", "wrmsr")
                            for x in insns[lo:hi])
            lowered = expr.lower()
            if "systembuffer" in lowered:
                source = "user"
            elif "const" in lowered:
                source = "fixed"
            elif "result of call" in lowered:
                source = "derived"
            else:
                source = "unclear"
            sites.append({"addr": ins.address, "func": start, "expr": expr,
                          "cpuid": has_cpuid, "source": source})
    return sites


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("driver")
    args = ap.parse_args()

    loaded = load(args.driver)
    if not loaded:
        raise SystemExit("no .text section")
    info, insns = loaded
    kind, detail = gate(info)
    print(f"gate: {kind}" + (f"  ({detail})" if detail else ""))
    sites = map_sites(info, insns)
    if not sites:
        print("map:  no MmMapIoSpace call")
    for site in sites:
        extra = "  cpuid/msr in function" if site["cpuid"] else ""
        print(f"map:  {site['addr']:#x}  func {site['func']:#x}  "
              f"{site['source']}  {site['expr']}{extra}")


if __name__ == "__main__":
    main()
