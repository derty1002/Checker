# HolyCheck Detector

Static analyser for Windows PE files modified by the **HolyCheck hotkey
injection service**.  It detects the modifier's *architecture* without
comparing the sample to an original file and without ever executing it.

The tool is a console application, works fully offline and is designed to be
packaged with PyInstaller.

> **Safety.** Analysed files are only read, parsed and disassembled.  The tool
> never runs them, never loads them as libraries, never calls into them and
> never spawns a subprocess for a sample.

## What it detects

The modifier wraps the original executable:

1. **Loader core** — the appended entry code walks the PEB
   (`gs:[0x60]`/`fs:[0x30]`), reads the loader module list, parses the export
   directory by hand and resolves API names through a `ror`/`add` hash loop.
2. **Hotkey core** — it resolves `RegisterHotKey`, registers a system-wide
   hotkey, pumps messages with `GetMessageW` and dispatches on `WM_HOTKEY`
   (`0x312`).
3. **Hand-off** — it saves the full register state at the entry point,
   restores it and jumps back to the original entry point in an earlier
   executable section.

A `MATCH` requires **all three** families in the same entry-point region.  A
high-entropy section, an unusual section name, a generic hotkey import or a
`CreateThread` import is never enough.

### Recovered hotkeys

When a `RegisterHotKey` call is identified, the analyser walks backwards over
the already-decoded instructions and recovers its arguments.  It supports the
Microsoft x64 register convention (`RCX`, `RDX`, `R8`, `R9`) and the x86 stack
convention (`push` arguments or stores to `[esp+N]`).  Values may come from
immediates, intermediate registers, `mov`/`xor`/`or`/`and`/`lea`/simple
arithmetic, or known static data.  Anything that cannot be proven is reported
as unknown rather than guessed.

Each combination carries one of three confidence levels:

| Level | Meaning |
| --- | --- |
| `HIGH` | The call is confirmed, modifiers and Virtual Key were recovered, and `WM_HOTKEY` handling is linked. |
| `MEDIUM` | The call and combination were recovered, but the `WM_HOTKEY` link was not confirmed. |
| `LOW` | Only indirect evidence or a partially recovered combination. |

A recovered hotkey is **reporting evidence only**.  It does not add a new
scoring rule and cannot by itself turn a verdict into `MATCH`.  `MOD_NOREPEAT`
is decoded but omitted from the displayed combination, and unknown Virtual-Key
codes are printed as `VK_0xNN`.

### API provenance

A bounded static abstract interpreter (`analyzer/api_analyzer.py`) follows
function pointers from direct IAT slots through `GetProcAddress`,
`LdrGetProcedureAddress`, `LdrLoadDll`, `LoadLibraryA/W` and ordinary
register/stack moves.  It records the API name, call RVA, call type
(`import_iat`, `indirect_register`, `indirect_memory`), resolution method,
module, recovered arguments and confidence.  At a control-flow join a fact is
kept only when every predecessor agrees; conflicting targets are marked
ambiguous instead of being propagated from one branch.

This provenance is used to identify the `RegisterHotKey` call behind an
indirect call and to populate the loader/import context.  It is **not a scoring
rule**: API presence or dynamic resolution alone adds no score.  The loader's
legacy plaintext gate and the hotkey strict-call scoring gate are unchanged.
`--no-api-tracking` disables the module.  Normal output stays compact; verbose
output and the JSON report contain the full provenance.

Example single-file output:

```text
Detected hotkeys:
  [HIGH] Shift + R
         API: RegisterHotKey (dynamic_export)
         Modifiers: 0x4004 (Shift)
         Virtual Key: 0x52 (R)
         RVA: 0x14F312
         Arguments: 4/4 recovered (complete)
         WM_HOTKEY: linked at RVA 0x14F333
```

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `MATCH` | The loader core, hotkey core **and** hand-off architecture were all found. |
| `SUSPICIOUS` | Strong but incomplete evidence (one required family is missing or below threshold). |
| `UNKNOWN` | The analysis could not be completed (capstone missing, parse errors) or the file is not a PE. |
| `CLEAN` | None of the analysed indicators were found. **This is not proof that the file is safe.** |

## Installation

```powershell
python -m pip install -r requirements.txt
```

Python 3.11+ is required.  `capstone` is strongly recommended: without it the
tool still parses the PE and reports structural evidence, but it cannot confirm
the loader/hotkey/hand-off code shape and will return `UNKNOWN` instead of
`CLEAN` when no evidence is found.

`lief` and `yara-python` are optional and are reported as unavailable if
missing.

### Building a standalone executable

```powershell
python -m pip install -r requirements.txt pyinstaller
python -m PyInstaller --noconfirm Checker.spec
```

`Checker.spec` is the compact release build.  It excludes modules that are not
reachable at runtime (LIEF, Pygments and unused Rich helpers, unused stdlib
packaging modules) while keeping OpenSSL-backed `hashlib` for full-speed
SHA-256.  The result is `dist\Checker.exe` (about 10.9 MiB in the current
Python 3.15 build).  `holycheck-detector.spec` is retained as the legacy build
definition.

`main.py` calls `multiprocessing.freeze_support()` before `main()`, which is
required for `--jobs` to work inside a one-file PyInstaller build.

Only the executable filename changed.  The internal tool name and the JSON
`tool` field remain `HolyCheck Detector` so existing reports and cache keys
stay compatible.  The `signatures` folder must be bundled (as shown) because
`signatures/builtin.json` is loaded at runtime.

## Usage

```powershell
# single file
python main.py samples\HolyCheck_2_modified.exe

# recursive folder scan, verbose, JSON report
python main.py C:\samples --recursive --verbose --json report.json

# folder scan: recovered hotkeys are shown by default
python main.py C:\samples

# old compact table without hotkey lines
python main.py C:\samples --no-show-hotkeys

# large folder: two workers, persistent SHA-256 cache, live progress
python main.py C:\samples --jobs 2 --json report.json

# sequential scan, no cache
python main.py C:\samples --jobs 1 --no-cache

# disable a module
python main.py sample.exe --no-signatures

# disable universal API provenance (hotkey report falls back to heuristics)
python main.py sample.exe --no-api-tracking

# adjust the suspicious threshold
python main.py sample.exe --threshold-suspicious 2.5
```

Exit codes: `0` = scan completed without a match, `1` = at least one `MATCH`,
`2` = fatal error.

### Large folders, memory and progress

Folder scans use a conservative `ProcessPoolExecutor` (`--jobs`, default `2`).
Each worker analyses one file at a time, then releases the file mapping and the
section views.  Batch results keep only the path, size, hashes, verdict, score,
findings and module timings — never section contents or decoded CFGs.  This
keeps memory proportional to the largest file rather than the whole folder.

`--progress` (default) draws a single updating line on **stderr**:

```text
HolyCheck Detector

Scanning: C:\samples

Files found: 18432
Processed: 9984 / 18432  Progress: 54.2%  Speed: 38.6 files/sec  Elapsed: 04:19  CLEAN: 9964  MATCH: 3  SUSPICIOUS: 17
```

Live updates are only drawn on a terminal.  Redirected output, `--json` and
`--quiet` stay clean.  Use `--no-progress` to suppress the header as well.

### Cache

Results are cached by **SHA-256 + analyser/rules fingerprint** in
`%LOCALAPPDATA%\HolyCheckDetector\cache` (override with `--cache-dir`).  The
fingerprint includes the tool version, the signature-file digest and every
analysis-affecting option, so changing rules invalidates old entries.  Entries
are written atomically; a corrupt entry is ignored.  Disable with `--no-cache`.

### Measured performance

Measured on the supplied 1.6 GB / 13-file folder (Windows 10, Python 3.15,
single machine).  "Legacy" is the pre-optimisation path reconstructed by
`tests/benchmark.py --legacy`; rules and thresholds are identical.

| Workload | Legacy | Current | Speed-up |
| --- | ---: | ---: | ---: |
| `Code.exe` (227 MB) | 24.8 s / 716 MB | 1.3 s / 307 MB | ~18.6x |
| `cc30wk.exe` (61 MB, packed) | 59.6 s / 358 MB | 2.8 s / 126 MB | ~21.5x |
| 1.6 GB folder, 13 files | > 30 min (did not finish) | 8.2 s with `--jobs 2`; 16.6 s with `--jobs 1` | > 200x |

The main fixes were: `pefile` fast-load with only imports/exports/TLS parsed;
memory-mapped, zero-copy section views; sampled section entropy; a table-driven
island scan with a cheap incompressibility pre-filter; early termination of
basic-block disassembly; Capstone lite-mode for candidate validation; and
per-file memory release.  Re-run the benchmark with:

```powershell
python tests/benchmark.py --path C:\test\exefiles\Code.exe
python tests/benchmark.py --path C:\test\exefiles\Code.exe --legacy
python tests/benchmark.py --path C:\test\exefiles --jobs 2
```

### JSON report

`--json report.json` writes a single object:

```json
{
  "tool": "HolyCheck Detector",
  "version": "0.5.0",
  "generated_at": "...",
  "results": [
    {
      "file": "...",
      "sha256": "...",
      "pe": { "sections": [ ... ], "imports": { ... } },
      "findings": [ { "id": "...", "rva_hex": "0x...", "file_offset_hex": "0x..." } ],
      "hotkeys": [
        {
          "combination": "Shift + R",
          "confidence": "HIGH",
          "call_rva_hex": "0x14F312",
          "modifiers": 16388,
          "modifiers_hex": "0x4004",
          "virtual_key": 82,
          "virtual_key_hex": "0x52",
          "api": "RegisterHotKey",
          "api_source": "dynamic_export",
          "arguments_complete": true,
          "arguments_recovered": 4,
          "arguments_total": 4,
          "wm_hotkey_linked": true
        }
      ],
      "api_analysis": {
        "available": true,
        "call_count": 14,
        "dynamic_names": ["RegisterHotKey"],
        "calls": [ { "call_rva_hex": "0x29B27B", "api_name": "RegisterHotKey", "call_type": "indirect_register", "method": "getprocaddress", "confidence": "high" } ]
      },
      "verdict": { "verdict": "MATCH", "score": 12.75, "matched_families": [ ... ] },
      "modules": { ... }
    }
  ]
}
```

Every finding carries an RVA, a file offset, the section and a short evidence
string.  Every hotkey entry also carries its API-resolution source, argument
completeness and `WM_HOTKEY` link state.  Recovered combinations are appended
to the batch table by default; pass `--no-show-hotkeys` for the old compact
table without hotkey lines.

## Architecture

```
main.py                     CLI + orchestration
analyzer/
  pe_parser.py              defensive PE32/PE32+ parser (+ optional LIEF)
  models.py                 shared dataclasses and JSON helpers
  entropy_analyzer.py       Shannon entropy, compression ratio, island finder
  section_analyzer.py       section flags, appended-layout and filler analysis
  entrypoint_analyzer.py    entry-point location and first instructions
  import_analyzer.py        import groups and dynamically resolved API strings
  api_analyzer.py           bounded static API-pointer provenance tracker
  disassembler.py           capstone wrapper + control-flow graph builder
  control_flow_analyzer.py  cross-section and restore/hand-off detection
  loader_analyzer.py        PEB/Ldr/export/hash/hook detection
  hotkey_analyzer.py        RegisterHotKey / message loop / WM_HOTKEY detection
  hotkey_recovery.py        bounded argument recovery, VK names and confidence
  signature_analyzer.py     generic byte/string signatures (+ optional YARA)
  cache.py                  SHA-256 + rules/config fingerprint cache
  config.py                 configuration and module toggles
detection/
  rules.py                  evidence families
  scoring.py                family scores and weighted total
  verdict.py                mandatory MATCH conditions
reports/
  report.py                 console and JSON output
signatures/
  builtin.json              generic, non-sample-specific signatures
```

Each analysis module is independent and can be disabled from the command line.
Optional libraries (`lief`, `yara-python`, `rich`) are imported defensively.

## Detection notes

* The section name, exact hashes and "entry point in the last section" are
  **not** required signatures.  They are reported only as context.
* High entropy is not treated as proof.  The hidden code island is validated
  with capstone before it contributes evidence.
* The loader/hotkey/hand-off analyses are bounded to the entry-point region
  (default `0x4000` bytes after the entry point), so a multi-megabyte filler
  does not slow the scan down.
* API names such as `RegisterHotKey` or `LoadLibraryA` are generic; the tool
  only counts them when they are resolved dynamically and combined with the
  matching code shape.
* Hotkey argument recovery is static and bounded.  It stops at calls and
  branches, never executes sample code, and never treats an unproven value as
  known.  Partial recovery is shown as `unknown`/`VK_0x??` with `LOW`
  confidence; the presence of a hotkey does not change the existing weights or
  `MATCH` conditions.
* Every PE file receives the deep analysis.  The quick pass only avoids it for
  files that are not PE images or cannot be parsed at all; the absence of a
  static `RegisterHotKey` import is **never** used to skip code analysis,
  because the modifier resolves its APIs dynamically.
* Section entropy and compression are estimated from evenly spaced samples;
  the hidden-island scan still evaluates full 256-byte windows.  Sections over
  64 MB are scanned at the head and tail, and such a result is marked
  incomplete (`UNKNOWN`, never `CLEAN`).  Incompressible windows are skipped by
  a cheap zlib pre-filter; code-like islands remain fully evaluated.

## Limitations

* The detector targets this specific modifier architecture.  Other injectors,
  packers or hotkey tools are intentionally not reported as `MATCH`.
* A `CLEAN` verdict means "the analysed indicators are absent", not "safe".
* YARA support requires `yara-python`; the builtin signature set is deliberately
  small and only corroborates code analysis.
* The cache stores reports, not samples.  Deleting the cache directory is always
  safe; the next scan simply re-analyses the files.
* A file whose very large high-entropy section could only be scanned at the head
  and tail is reported as `UNKNOWN` with an explicit warning, not `CLEAN`.
