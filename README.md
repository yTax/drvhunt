# drvhunt

Static triage for signed Windows drivers that expose physical memory access.
Nothing is loaded or executed.

## What it does

**Stage 1** â€” walks `.sys` files, parses imports, flags dangerous primitives
(`ZwOpenSection`/`ZwMapViewOfSection`, `MmMapIoSpace`, `MmGetPhysicalMemoryRanges`,
process ops, MSR), and cross-checks every hash against the Microsoft vulnerable
driver blocklist and the LOLDrivers feed.

**Stage 2** (`--deep`) â€” disassembles with `dumpbin`, maps each `call qword ptr [IAT]`
to its API, and pulls the `CTL_CODE`-shaped constants found near calls to the
dangerous APIs. That gives candidate IOCTL numbers to feed into a disassembler.

## Usage

```
python drvhunt.py <dir-or-file> [--deep]
                  [--blocklist DriverPolicy_Enforced.xml]
                  [--loldrivers drivers.csv]
```

Inputs:

- blocklist: <https://aka.ms/VulnerableDriverBlockList> â†’ `DriverPolicy_Enforced.xml`
- LOLDrivers: <https://www.loldrivers.io/api/drivers.csv>
- `dumpbin.exe` for stage 2 (part of Visual Studio); set `DRVHUNT_DUMPBIN` if it
  isn't in a default path

## Output

```
LOL   B147A26DAD59 section-map,mmmapio,phys-ranges DirectIo64.sys
      calls: MmGetPhysicalMemoryRanges, MmMapIoSpace, ZwMapViewOfSection, ZwOpenSection
      ioctl candidates: 0x8011E044 0x8011E04C 0x8011E050 0x8011E060 0x8011E080 ...
```

`MS` = hash or name is in the Microsoft blocklist, `LOL` = hash is in
LOLDrivers, `clean` = neither. Stage 2 on `gibepext.sys` returns
`0x0022E00C 0x0022E010`, which are its physical read/write IOCTLs.

## Limits

- imports are necessary, not sufficient: the driver also has to expose a
  user-facing IOCTL with a caller-controlled physical address
- switch-table dispatch hides codes from stage 2 (`pstrip64.sys` is an example)
- stage 2 skips files over 8 MB
- blocklist matching is by SHA-256 and file name only; page-hash rules are not
  evaluated

## Typical run

```
python drvhunt.py C:\Windows\System32\DriverStore\FileRepository --deep
```

On a stock 25H2 machine that's 262 drivers with dangerous imports, 14 of them
section-map and not blocklisted (Broadcom/NVIDIA/Hyper-V/storage drivers).
Most are hardware-internal, which is why stage 2 exists.

## MCP server

`mcp_server.py` wraps the scanner for an MCP client. One JSON-RPC object per
line on stdin/stdout, three tools: `scan`, `deep`, `dispatch`.

Register it in `opencode.json`:

```json
{
  "mcp": {
    "drvhunt": {
      "type": "local",
      "command": ["python", "path/to/drvhunt/mcp_server.py"],
      "enabled": true
    }
  }
}
```

Then the agent can call `scan` on `C:\Windows\System32\DriverStore\FileRepository`,
get the ranked list, and `deep` a specific file without leaving the session.

## Stage 3 status

`--dispatch` uses capstone: it finds the `DriverObject->MajorFunction[14]` store,
resolves the handler, follows one level of direct calls, and lists the
IOCTL-shaped constants in those regions.

Works:

```
DirectIo64.sys  handler 0x1400010C0  -> 0x8011E044 0x8011E04C 0x8011E050 ...
gibepext.sys    handler 0x140001E80  -> 0x0022E00C 0x0022E010
```

Still missed: dispatchers that use `sub eax, base; jmp [table+rax*8]` with no
`cmp reg, imm32` at all (`pstrip64.sys`). Resolving those needs the switch
table walked, which is the next step.

