# drvhunt

Static triage for signed Windows drivers that expose physical memory access.
No driver is loaded or executed; downloaded packages are only expanded and read.

## What it does

**Stage 1** - walks `.sys` files, parses imports, flags dangerous primitives
(`ZwOpenSection`/`ZwMapViewOfSection`, `MmMapIoSpace`, `MmGetPhysicalMemoryRanges`,
process ops, MSR), and cross-checks every hash against the Microsoft vulnerable
driver blocklist and the LOLDrivers feed.

**Stage 2** (`--deep`) - disassembles with `dumpbin`, maps each `call qword ptr [IAT]`
to its API, and pulls the `CTL_CODE`-shaped constants found near calls to the
dangerous APIs. That gives candidate IOCTL numbers to feed into a disassembler.

## Terminal UI

`tui.py` shows the cached sweep, the selected driver's imports, IOCTL cluster
and devices, and can start a live sweep.

```
python tui.py
```

<img src="docs/tui.png" alt="drvhunt sweep results" width="960">

Keys: `r` run a sweep, `l` load the cache, `s` save the table, `j`/`k` move,
`q` quit. `sweep.json` is written under `corpus/` and read on start. Screenshot is redacted: driver names, packages, hashes and update ids are placeholders.

## Usage

Python 3.11 or newer. Dependencies:

```
pip install -r requirements.txt
```

```
python drvhunt.py <dir-or-file> [--deep]
                  [--blocklist DriverPolicy_Enforced.xml]
                  [--loldrivers drivers.csv]
```

Inputs:

- blocklist: <https://aka.ms/VulnerableDriverBlockList> -> `DriverPolicy_Enforced.xml`
- LOLDrivers: <https://www.loldrivers.io/api/drivers.json>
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

## Stage 3

`--dispatch` recovers the IOCTL codes and the handler each one branches to. The
control code is read from the I/O stack location (`IoControlCode` at `+0x18`);
the pass anchors on that read, follows the register, and records every value it
is compared against through an equality branch, with the branch target as the
handler:

```
dispatch 0x1400112CF  codes=6  groups=1  switch=0
ioctl codes: 0xA0406400->0x14001130E 0xA0406404->0x140011307 ...
```

Codes hoisted into a register (`mov r,code; cmp cc,r`) and small codes (device
type 0) are both caught: the `+0x18` read is what tells an IOCTL compare from
any other integer, so no constant-range guess is needed. Each `code -> handler`
edge is what the handler analysis reads next.

With no control-code read, the pass falls back to clustering `CTL_CODE`-shaped
constants by proximity, so a driver the anchor misses still reports something.
Across the namazso corpus the anchored pass plus the fallback recover codes in
about three quarters of the files, up from under a third for clustering alone.

Not covered: dispatchers that compute the code and jump through a table
(`sub eax, base; jmp [tbl+idx*8]`) are flagged `switch=1`, but the table targets
are not walked yet; builds that read the code off an already-advanced
`Parameters` pointer rather than `+0x18` fall through to the cluster pass.
Walking the switch table and following the stack-location fetch are the next
step.

## Caller gate and map provenance

`analysis.py` answers two questions the imports alone cannot:

```
python analysis.py some-driver.sys
```

```
gate: SYSTEM  (ZwOpenProcessTokenEx, ZwQueryInformationToken, RtlEqualSid)
map:  0x140001e46  func 0x140001e18  derived  [rcx] (parameter pointer)
      | caller 0x140002cff passes slot[rsp+0x40] <- ...
```

`gate` is `SYSTEM` when the driver opens the caller token and compares a SID,
`token` when it opens one without the compare, `none` otherwise. A SYSTEM gate
means a user process cannot issue the IOCTL; the sweep subtracts 25 points for
it and shows the value in the detail panel.

`map` walks the `MmMapIoSpace` argument backwards. `user` means the physical
address came from the IRP system buffer, `fixed` means a constant, `derived`
means a platform helper or CPUID result, `unclear` means the chain did not
resolve. The expression is printed next to the verdict so the answer can be
checked by hand.

## Catalog skim

`catalog.py` queries the Microsoft Update Catalog and scores driver packages by
recency and by whether the title looks like a user-facing utility (RGB, fan,
thermal, overclock, peripherals) instead of core plumbing. Nothing is
downloaded.

```
python catalog.py "corsair" --top 10
python catalog.py --scenes --top 20
```

Output:

```
 22  12/20/2022  Drivers (Other Hardware)  CORSAIR MEMORY, INC. - Monitor - 1.0.0.0
      id=f58f78b7-...  17 KB
 21  6/6/2024   Drivers (Other Hardware)  ASUSTeK Computer Inc. - Mouse - 1.0.58.0
      id=94eda81f-...  1.1 MB
```

Scenes are the built-in query list (rgb, fan control, thermal, overclock,
gaming keyboard, gaming mouse, motherboard utility, water cooler, lcd display).
The score is recency (0-50) plus keyword and vendor weight, minus anything that
looks like a security update.

Downloading and scanning is `sweep.py`; see the next section.


## Bring your own catalog

The tool ships no query list and no results. Point it at a catalog you built:

```
python sweep.py --queries my-terms.txt --pages 2 --download 12
python sweep.py --catalog my-catalog.json --download 12
```

`my-terms.txt` is one search term per line. `my-catalog.json` is a list of
objects with `id`, `title`, `version`, `date`, `size`, `classification`; scoring
happens locally. With no source argument the sweep refuses to run.

That keeps the repository a scanner. Candidate drivers, hashes and packages stay
under `corpus/`, which is gitignored.

`drvhunt.toml` holds the defaults used when no flag is given:

```toml
[catalog]
queries = ["asus", "msi", ...]
pages = 2
queries_file = ""
catalog_file = ""

[sweep]
download = 18
out = "corpus/sweep"

[paths]
blocklist = "corpus/DriverPolicy_Enforced.xml"
loldrivers = "corpus/loldrivers.csv"

[ui]
cache = "corpus/sweep.json"
```

Set `catalog_file` to a package dump to skip searching entirely. Set
`queries_file` to keep the term list outside the repository. Command-line flags
override the file.

## Catalog sweep

`sweep.py` runs the whole pipeline: search the catalog, pick packages, download
and expand them, scan every `.sys`, rank the drivers by primitive and context.

```
python sweep.py --pages 1 --download 12
python sweep.py --query asus --query corsair --download 6 --json
```

Selection skips INF-only package classes (monitor, keyboard, mouse, camera,
audio, firmware) and takes at most two packages per vendor. Ranking is exposed
primitive (mmmapio > section-map > phys-ranges), a `\Device\PhysicalMemory`
string in the image, build recency, IOCTL code cluster size, and a
`IoCreateSymbolicLink` import. Microsoft blocklist hits drop by 1000, LOLDrivers
hits by 60.

Example output:

```
152 packages, downloading 12
9 drivers with dangerous imports
 109 clean 2025-02-05  mmmapio  driver.sys
      vendor package
      apis: MmMapIoSpace
      ioctl codes: 12  symbolic link: 1
```

Signing: these packages are distributed by Microsoft and the extracted binaries
carry the WHQL EKU `1.3.6.1.4.1.311.10.3.39`, which is what HVCI checks. The
remaining gate is the blocklist, and the sweep checks it.

Not covered: no IOCTL probing, so "has a code" is not "the code maps memory".
A driver with `symbolic link: 0` can still expose a device interface through WDF.

## Corpus sources

`corpus.py` fetches the known collections into `corpus/` (gitignored) and runs
the scanner against them with the blocklist and LOLDrivers feeds applied.

```
python corpus.py update
python corpus.py scan
python corpus.py scan --deep --dispatch
```

`update` pulls:

- `namazso/physmem_drivers` - signed drivers that expose physical memory or
  kernel memory primitives, one file per build. 132 files, 40 driver families.
- LOLDrivers API - 713 records, 2430 samples, flattened to a SHA-256 list.
- Microsoft vulnerable driver blocklist - 1660 hashes, 151 file names.

`scan` defaults to `--sort date`, so the newest builds come first.

Current numbers for the namazso corpus:

```
132 drivers with dangerous imports
 65 expose \Device\PhysicalMemory
 63 of those are not on the Microsoft blocklist
 40 distinct driver families
```

Every file in that corpus is also in LOLDrivers, so anti-cheat vendors already
have the hashes. The corpus is useful for testing a pipeline or for parts, not
as a source of a driver nobody recognises. Fresh drivers come from the Update
Catalog or a vendor installer that has not been indexed yet.

## Ledger

`ledger.py` keeps a sqlite record of every hash the funnel has seen: where it
first turned up, when, its primitives, and whether it is on an abuse feed. A
re-run records what it scans and reports only what it has not seen before, so
sweeping a DriverStore twice surfaces the new drivers instead of the whole list.

```
python ledger.py import --blocklist corpus/DriverPolicy_Enforced.xml \
                        --loldrivers corpus/loldrivers.csv
python ledger.py add C:\Windows\System32\drivers --source driverstore
python ledger.py novel C:\Windows\System32\drivers
python ledger.py stats
```

The Microsoft blocklist and LOLDrivers fold in as known rows, so a hash anyone
already tracks is never counted as novel. `novel` lists what is new without
recording; `add` records. The database is `[ledger].db` from `drvhunt.toml`
(`corpus/ledger.db` by default, gitignored).

```
138 hashes: 134 samples, 4 known-bad, 134 with primitives
   137 namazso
     1 blocklist
```

