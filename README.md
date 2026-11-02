# DFT – Digital Forensics Toolkit

DFT is a desktop forensic workstation for Linux, written in Python with a PySide6 GUI and an optional C++ helper library. It covers:

- **Investigations:** cases, evidence intake with hashes and chain of custody, a tamper-evident audit log, a unified timeline, IOCs, search and reports.
- **Analysis modules:** files, disks, memory (Volatility 3), Windows and Linux artefacts, browsers, mobile backups, documents, images and network captures.
- **Malware triage and reverse engineering:**
  - disassembler with control-flow graphs and cross-references
  - Ghidra decompilation
  - extraction of embedded payloads
  - dynamic analysis, either emulated or in a VM sandbox
  - an emulated debugger
  - a Cheat-Engine-style memory editor (scanner, cheat tables, pointers, hotkeys, what-writes)

> **Read [docs/LIMITATIONS.md](docs/LIMITATIONS.md)** before relying on any result.
> DFT is a tool to support an examiner, not a substitute for one.

## Install

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[full,re,dev]"   # drop extras you don't need
./scripts/build_native.sh                   # optional C++ acceleration (needs cmake + a C++17 compiler)
```

Each optional engine is detected at run time. A module whose dependency is missing reports itself as unavailable; it never returns invented results.

Use `dft info` to see which engines are available.

| Feature | Needs |
|---|---|
| Disk images | `pytsk3`, plus `libewf-python` for E01 |
| Memory | `volatility3` |
| YARA | `yara-python` |
| Disassembler / extractor | `capstone`, `pefile`, `pyelftools` |
| Patching (typing assembly) | `keystone-engine` (byte patches work without it) |
| Emulation / debugger | `speakeasy-emulator`, `unicorn` |
| Memory editor | `numpy`, `capstone`; optional `keystone-engine` (assemble), `jeepney` (system-wide hotkeys) |
| Decompiler | [Ghidra](https://ghidra-sre.org) 11+ with a JDK. Auto-detected in `/opt/ghidra`, or set its folder in Settings. |
| VM sandbox | libvirt/`virsh` and a prepared Windows VM. See [docs/SANDBOX.md](docs/SANDBOX.md). |

## Run

```bash
.venv/bin/dft-gui                 # desktop workstation
.venv/bin/dft demo                # build a fully analysed demo case from synthetic data
.venv/bin/dft --help              # CLI: case, evidence, analyze, quick, timeline, ioc, search, report, workflow, ...
```

Typical CLI session:

```bash
dft case create "Laptop seizure 42" --investigator "A. Examiner"
dft evidence add CASE-... /mnt/evidence/disk.E01 --type disk_image
dft analyze CASE-... CASE-...-EV001 disk.filesystem
dft report CASE-... --format pdf --out report.pdf
dft quick re.static ./sample.exe          # ad-hoc: nothing is stored
```

## Working with the window

- **Appearance** (Settings → Appearance, applies immediately): theme (*terminal* graphite with a small accent — default,
  *dark*, *light*), accent colour (green, cyan, blue, violet, pink, red, amber, white), text size, density (compact /
  comfortable / spacious), font (monospace everywhere, monospace for data only, system font), corner style and the
  blinking logo cursor.
- **Any size:** pages scroll when the window is smaller than they need, button rows wrap, and the sidebar
  collapses to icons (☰ button, or automatically below 900 px).
- **Pages in their own windows:** drag a page from the sidebar out of the window, use the ⧉ button in the top bar
  (Ctrl+Shift+N), or right-click a sidebar entry → *Open in a new window*. Move that window to another screen and keep
  working in the main window. Close it (or use its dock button, or drag the page onto the main window) to put it back.
  Several pages can be out at once; each page exists once, so it is moved, not copied. On Wayland the desktop decides
  where a new window appears; drag it to the screen you want.

## Reverse engineering in the GUI

These pages are in the **REVERSE ENGINEERING** section of the sidebar.

### Disassembler
- **Panes:** functions, imports, strings and the payload tree on the left; disassembly, graph, decompiler and hex in the middle; cross-references on the right.
- **Navigation:** double-click an operand to follow it, use the address box (or a function name) to jump, and **Back** to return.
- **C code side by side:** each function you open is decompiled automatically by Ghidra and shown next to the assembly. The first time per file, Ghidra analyses the whole program in the background (from seconds to minutes); after that it is cached per SHA-256 and instant. Ghidra writes C-style pseudo-code and restores C++ names where the program still contains them.
- **Written in:** the header line shows the detected source language and compiler (MSVC C++, GCC, Go, Rust, Delphi, .NET, Python/PyInstaller, AutoIt, VB6, packers such as UPX), with the evidence in its tooltip and a hint on how to get closer to the source. For .NET, Python and AutoIt programs the original code is largely recoverable with the tools named; for native code it is not.
- **Patching:** right-click an instruction for *Assemble…* (type new assembly, e.g. `jmp 0x401050`), *Edit bytes…*, *NOP out*, *Invert jump* or *Make jump unconditional*. You see the old and new bytes before applying; shorter code is padded with NOPs to the next instruction boundary.
  - The listing, graph and cross-references are re-analysed so they show the patched code (marked ✎).
  - The **Patches** tab lists every change with its old and new bytes; any patch can be reverted.
  - **Save patched copy…** writes a **new file** plus a `.patches.json` record with both hashes. The original file or evidence is never modified, and saving is recorded in the audit log.
- **Save analysis to case:** stores the results through the `re.static` module, so findings, payloads and IOCs are recorded with the case.

### Dynamic analysis
Pick the mode for each run:
- **Emulation** (safe default): the Speakeasy emulator interprets the code against a simulated Windows. Nothing runs on your machine. Some samples stop early when they use APIs or instructions the emulator lacks; DFT reports where and why.
- **VM sandbox:** the sample really executes inside a disposable libvirt Windows VM.
  - DFT refuses to run when the VM's network is not isolated, or when it has shared folders or PCI passthrough.
  - The VM is reverted to its clean snapshot before and after every run.
  - Setup is in [docs/SANDBOX.md](docs/SANDBOX.md).

### Debugger (emulated)
- Controls: start, step into (F7), step over (F8), continue (F9), run to an address (F4).
- Breakpoints can be set on an address or an API name, such as `CreateFileW`.
- Registers are editable, and you can view and patch memory or browse the memory map and the API-call log.
- Patches change emulator memory only. The file on disk is never modified.

### Memory editor (Cheat-Engine-style)
Scan and edit the memory of a live program you own (page **Reverse engineering → Memory editor**).
- **Scanning:** integers (8–64-bit, signed/unsigned), float, double, text (UTF-8/UTF-16) and byte patterns with `??` wildcards.
  First scan: exact, bigger, smaller, between, unknown initial value. Next scan: exact, bigger, smaller, between, changed,
  unchanged, increased (by), decreased (by), optionally *compared to the first scan*. Undo scan, float rounding modes
  (rounded / truncated / exact), fast aligned scan, writable/executable filters, address range or module filter, and
  pausing the program while scanning.
- **Cheat table:** addresses, multi-level pointers (`[[game.exe+1A2B0]+10]+8` expressions), groups, colours, hex display,
  descriptions. Change values (several at once), freeze with *set*, *allow increase* or *allow decrease*.
- **Code patches:** replace instructions with NOPs or assemble new ones; the original bytes are checked before writing and
  restored when you untick the entry. A patch can also find its address by a unique byte pattern.
- **Hotkeys:** per entry; actions toggle, activate, deactivate, set value, increase by, decrease by. They work while DFT
  has focus; **Enable system-wide hotkeys** registers them with the desktop (KDE/GNOME portal, you confirm them in the
  desktop's dialog) so they also work in-game. This needs the `jeepney` package (`pip install jeepney`).
- **Pointer scanner:** finds static pointer chains to an address (levels, max offset, negative offsets), and filters them
  after a restart of the program by new address or by value. Results can be saved and loaded.
- **Find out what writes / accesses an address:** x86-64 hardware breakpoints (Linux, ptrace) list each instruction with
  its hit count and registers; one click turns an instruction into a NOP code patch.
- **Find base address (one click):** select a value and click *Find base address*. DFT works out where its address comes
  from — a static address inside the game plus pointer offsets — **without restarting the game**:
  it checks whether the value is already static, watches which game instructions use it (the game's own code confirms the
  field offset), searches pointer chains, keeps re-checking them for a few seconds while you play, and ranks the best one
  first (chains that only work because two heap blocks happen to be adjacent are flagged). *Use for this entry* turns the
  entry into that pointer.
- **Dissect structure:** shows the memory around a value as int / float / pointer / text with live updates (changed values
  in red), so neighbouring values (gold next to health) are one right-click away, with the same pointer path; double-click
  a pointer to open what it points to.
- **Restart program / re-attach automatically:** restart a game started from DFT with one button, or let DFT re-attach when a
  program with the same name starts again. The table is kept and pointer entries resolve again by themselves.
- **Auto-save:** the table is saved per program in DFT's data folder and loaded again the next time you attach to it
  (entries start switched off).
- **Shortcuts in the table:** Space toggles, Enter changes the value, Del deletes, Ctrl+C copies the address expression.
- **Memory viewer:** live disassembly and editable hex of any address.
- **Tables:** saved as `.dftct` (JSON). Cheat Engine `.CT` files can be imported and exported; their auto-assembler and Lua
  scripts are kept as text but **not executed**.

Every attach, write, patch, watch and pointer scan is written to the audit log.

On Linux with `kernel.yama.ptrace_scope=1` (the default on most distributions), DFT can only open processes that it started itself
(and their children). Use **Select process → Start program…** for those, e.g. `wine game.exe`. For Steam/Proton games started by
Steam, you would have to lower `ptrace_scope` yourself (a system security setting; DFT does not change it).

**Never start malware with Start program.** It runs natively on your machine.

## Safety rules built into DFT

- **Evidence is never modified.** It is copied or referenced read-only, hashed on intake and re-verified.
- **No automatic uploads.** Threat-intelligence lookups are disabled until you add an API key, and each lookup asks for your approval.
- **Samples are never run on the host.** Dynamic analysis runs only through the emulator or an isolation-checked VM, and only when you start it.
- **Parsers run in a resource-limited sandbox process** with network sockets blocked. A failing parser produces an honest error result.
- **Every action is written to a hash-chained audit log.**

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) – how the pieces fit together
- [docs/PLUGIN_DEVELOPMENT.md](docs/PLUGIN_DEVELOPMENT.md) – writing your own module
- [docs/SANDBOX.md](docs/SANDBOX.md) – preparing a VM for dynamic analysis
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md) – what DFT does not do, and what is untested
- [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) – development, tests, and what must never be committed

## Tests

```bash
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest
```

All test data is synthetic and generated at run time (`dft samples <dir>` or `scripts/generate_sample_data.py`). No real evidence or malware is part of the repository.

## License

MIT. See [LICENSE](LICENSE).
