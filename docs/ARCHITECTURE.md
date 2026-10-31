# Architecture

```
            ┌──────────────┐   ┌───────────────┐
            │  dft-gui     │   │  dft (CLI)    │      user interfaces
            │  PySide6     │   │  argparse     │
            └──────┬───────┘   └──────┬────────┘
                   │  same services   │
   ┌───────────────┴──────────────────┴────────────────────────────┐
   │ core: cases, evidence, settings, hashing, time, safety, sandbox│
   │ analysis.service  ── runs a module, stores results, audits it  │
   │ timeline · threat intel (IOCs) · search · reporting · workflows│
   └───────────────┬───────────────────────────────────────────────┘
                   │  ForensicModule plugin API
   ┌───────────────┴───────────────────────────────────────────────┐
   │ modules/*  file · disk · memory · malware · network · image ·  │
   │            document · windows · linux · browser · mobile ·     │
   │            threat_intelligence · reverse_engineering           │
   └───────────────┬───────────────────────────────────────────────┘
                   │
   re/ (disassembler, extractor, Ghidra bridge, emulator, debugger, VM sandbox, memory editor)
   native/ (optional C++ library: entropy, histograms, pattern search)
   SQLite database (per installation) + case folders on disk
```

## Data and storage

- **Data home:** `$DFT_HOME`, by default `~/.local/share/dft`.
  - `dft.sqlite3`: cases, evidence, analyses, findings, events, IOCs, notes, settings and the audit and custody chains
  - `cases/<CASE-ID>/evidence/<EV-ID>/`: copied evidence, marked read-only
  - `cases/<CASE-ID>/analyses/`: module artefacts (extracted files, pcaps, reports)
  - `ghidra/<sha256>/`: cached Ghidra projects and decompiler output
  - `re_cache/<sha256>/payloads/`: payloads extracted by the disassembler page
  - `plugins/`: user plugins
- **Evidence intake** (`evidence/manager.py`) hashes the source (MD5, SHA-1, SHA-256).
  - Files up to a size threshold are copied; larger ones are referenced read-only in place.
  - Every access is recorded in the custody chain, and hashes can be re-verified at any time.
- **Audit and custody chains** (`database/audit.py`) are hash-chained:
  - `entry_hash = SHA-256(prev_hash ‖ canonical JSON)`
  - Changing, removing or reordering a row is detected by `verify_chain`.

## Running a module

`AnalysisService.run(case, module, evidence, target, options)`:

1. Resolves the evidence path and checks that the target stays inside it.
2. Records the access in the evidence's custody chain and creates an analysis record with status *running*. Evidence hashes are verified on demand (Evidence page or `dft evidence verify`), not before every run.
3. Executes the module. Unless the module opts out, this happens in a **sandbox child process** (`core/sandbox.py`) with:
   - limits on address space and CPU
   - `PR_SET_NO_NEW_PRIVS`
   - Python sockets disabled
4. Stores the `ModuleResult` with a SHA-256 of the stored result (checked again when it is loaded) and hashes of the artefacts, then writes an audit entry. The result contains:
   - status: `ok` / `partial` / `error` / `unavailable` / `cancelled`
   - findings, each typed *observed* / *extracted* / *interpretation* / *conclusion*
   - tables, timeline events, IOCs, artefacts, warnings and errors
   - tool versions

`ForensicModule.execute()` turns any parser exception into an honest `error` result. A module never presents partial output as complete.

## Reverse engineering (`dft/re`)

| File | Role |
|---|---|
| `binary.py` | PE/ELF/raw loader: sections, imports (IAT/GOT), exports, strings |
| `disasm.py` | Capstone recursive-descent disassembler: functions, basic blocks, CFG, call graph, xrefs to code/data/strings/APIs, thunk and PLT resolution |
| `extract.py` | Recursive payload extractor: PE resources, overlays, embedded and XOR-encoded PEs, ZIPs (encrypted members are listed, never cracked) |
| `patch.py` | Patches on an in-memory copy (keystone assembler, NOP, invert/force jumps, byte edits), revert, save as a new file with a JSON record |
| `langdetect.py` | Source language / compiler / packer identification from compiler traces (Rich header, Go pclntab, Rust panics, CLR header, PyInstaller, ...) |
| `ghidra.py` + `ghidra_scripts/DftExport.java` | Headless Ghidra analysis and decompilation, cached per SHA-256 |
| `emulate.py` | Speakeasy emulation of PE/shellcode, giving normalised behaviour events |
| `vmsandbox.py` + `guest/collect_state.ps1` | libvirt VM sandbox: readiness and isolation checks, revert → run → collect → revert |
| `behaviour.py` | Rules over normalised events (from the emulator or the VM), giving findings and IOCs |
| `emudbg.py` | Interactive debugger on the emulator (its own thread plus a command queue) |
| `memscan.py` | Process memory scanner (Linux `/proc/<pid>/mem`, Windows `ReadProcessMemory`) |
| `cheat.py` | Cheat table engine: address expressions, pointers, freeze, code patches, hotkey actions, `.dftct` and CE `.CT` |
| `pointerscan.py` | Pointer map, backwards pointer-path search, rescan |
| `basefinder.py` | One-click base address: static check, code-guided offset, pointer search, live validation, ranking |
| `watch.py` | "Find what writes/accesses" with x86-64 debug registers over ptrace |
| `hotkeys.py` | System-wide hotkeys via the XDG GlobalShortcuts portal (jeepney) |

The modules `re.static` and `dynamic.analyze` wrap these for cases and the CLI. The GUI pages in `gui/workspaces/reverse.py` use the libraries directly for interactive work.

## GUI

- `gui/app.py`: the main window, sidebar navigation and page registry.
- Each page is a `Workspace` (`gui/workspaces/*`).
- Long jobs run on a thread pool through `run_task(Task(...))`, with progress and cancellation. Results come back to the UI thread through Qt signals.
- `gui/state.py`: holds the database, plugin registry and current case. It emits `data_changed` and `case_changed` so pages refresh.

## Native acceleration

`native/cpp/dft_native.cpp` builds `libdft_native.so` (`scripts/build_native.sh`), which provides entropy, histogram, block-entropy and multi-pattern search over large files. Python loads it through `ctypes` (`dft/native/accel.py`) and falls back to pure Python when it is missing. Results are identical either way, and the tests check this.
