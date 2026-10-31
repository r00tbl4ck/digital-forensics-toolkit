# Limitations

DFT reports what it could and could not do; read the status, warnings and errors of every result. This page lists known limits and what has **not** been verified.

## Not yet tested in a real environment

| Area | State |
|---|---|
| **VM sandbox** (dynamic analysis, VM mode) | Tested end to end on a real Windows 10 Pro 22H2 guest (libvirt/KVM, Sysmon, isolated network) with DFT's harmless test program only: process tree, registry persistence, dropped file and DNS lookup were all captured, and the VM was reverted every time. It has **not** yet been exercised with real malware, with DLL samples, or with *run as interactive user*. Automated tests use a `virsh` test double. |
| **Memory editor on Windows** | The Windows backend (`ReadProcessMemory`/`VirtualQueryEx` through ctypes) is implemented but untested. Hardware-breakpoint watching and pause use Linux APIs only. The Linux backend is tested against a real native program (`tests/fixtures/game_target.c`). |
| **System-wide hotkeys** | The portal session was tested on KDE Plasma (Wayland) without binding keys; binding real keys shows a desktop confirmation dialog and was not automated. In-app hotkeys are tested. |
| **Memory editor with Wine/Proton games** | Module names and 32/64-bit detection for Wine PE images are implemented but not tested with a real game. |
| **Native-process debugger** | Not implemented. The debugger page debugs **inside the emulator** only. A gdb-based native debugger was deferred: the gdb on the development machine was broken (missing `libboost_regex`), so it could not be built and tested. |

## Reverse engineering

- **Memory editor**
  - Not included: speed hack, Cheat Engine auto-assembler and Lua scripting (imported scripts are shown as text only),
    code caves / code injection that grows code, trainer generation, kernel-mode access, Mono/.NET/Unity dissectors,
    structure dissection, and "find what writes" on non-x86-64 or non-Linux systems.
  - Hardware breakpoints use debug register DR0 only (one watch at a time per process); the program is traced while a
    watch window is open and is detached cleanly when it closes. Programs with anti-debugging may notice.
  - Pointer scans keep at most 5,000 paths and 200,000 candidates per level; very large processes can need several GiB
    of RAM for the pointer map.
  - *Find base address* gives the most likely chain, not a guarantee: only restarting the game proves a chain (use
    *Keep all for a rescan after restart*, then *Rescan* in the pointer scanner). The game-code step needs the game to use
    the value while it watches and confirms only the last offset; the heap-block check understands the glibc (Linux)
    allocator only, so for Windows/Wine games it is skipped.
  - *Re-attach automatically* matches by process name and, under `ptrace_scope=1`, can only open programs started from DFT.
  - Anti-cheat protected online games: do not use it there (bans, terms of service).

- **Disassembler**
  - Architectures: x86 and x86-64 (PE, ELF, raw).
  - Function discovery uses entry points, exports, symbols, call targets and prologue scanning. Obfuscated or packed code, jump tables and indirect calls are only partly resolved; the counts of unresolved jumps are shown.
  - It is not a substitute for IDA or Ghidra's full analysis. Use the Decompiler tab, which runs real Ghidra, for difficult functions.
- **Patching**
  - x86 and x64 only. Patches change bytes in place: code cannot be inserted or grown beyond the instructions it replaces, and relocations, signatures and integrity checks inside the program are not updated (the PE header checksum is).
  - A signed file is no longer validly signed after patching.
- **"Translate to C" / original language**
  - Ghidra's output is C-like pseudo-code reconstructed from machine code, not the original source: names, comments, types and structure are mostly lost.
  - The C view shows the ORIGINAL file even after you patch it; save the patched copy and open that to decompile the patched code.
  - Language detection is heuristic (compiler traces); stripped, packed or unusual binaries may be reported as unknown or misidentified. Every verdict lists its evidence.
- **Decompiler**
  - Needs a local Ghidra install. The first analysis of a large binary can take minutes; results are cached.
  - For ELF PIE files, DFT and Ghidra use different image bases. DFT maps between them, but an address can occasionally fail to match a Ghidra function.
- **Payload extractor**
  - Finds what is structurally there: resources, overlays, embedded and single-byte-XOR PEs, ZIPs.
  - It does not unpack custom packers and does not decrypt.
  - Password-protected archives are listed, and opened only with a password you supply.
  - Truncated or zero-filled samples are flagged rather than "repaired".
- **Emulation (Speakeasy)**
  - Emulates a subset of the Windows API. Many samples stop early on an unsupported API or instruction, on anti-emulation checks, or when they wait for network responses.
  - Results are then marked *partial* and the stop reason is shown. "No behaviour observed" does not mean "benign".
  - Example: the WannaCry worm payload stops after a few hundred instructions on an invalid instruction.
- **VM sandbox**
  - Evasive malware may detect the VM and stay dormant.
  - The isolated network has no DNS server, so DNS lookups never reach the wire and the packet capture is often empty. Sysmon still records the lookups (event ID 22).
  - Sysmon DNS events can carry the clock of the moment the snapshot was taken: Windows timestamps them from a source that the post-revert clock sync doesn't update. Process, file and registry event times are correct.
  - Known Windows background activity (search indexer, Edge updater, Defender, logs) and DFT's own helper processes are listed as category *other*, without IOCs. Malware that hides in exactly those paths would be labelled the same way, so check the *other* rows too.
  - Without Sysmon, file and registry activity is seen only as a before/after difference: deleted temporary files and transient values are missed.
  - The network is isolated, so command-and-control servers never answer and later stages never download.

## General forensics

- **Encryption and access controls are never bypassed.** BitLocker, LUKS, FileVault, encrypted iOS or Android backups and password-protected documents are reported as encrypted. They are analysed only when the examiner supplies decrypted data.
- **Volatility 3** needs symbol tables matching the memory image. Automatic symbol downloads are **off** by default (Settings → Memory analysis).
- **Carving** is signature-based. Fragmented files are recovered incompletely or not at all.
- **Timestamps:** artefacts with local-time stamps need the source timezone set on the evidence item. Otherwise they are marked as having an unknown timezone, not silently treated as UTC.
- **Mobile:** works on unencrypted backups and extracted file systems only. DFT does not acquire data from devices.
- **Threat intelligence** lookups are optional, need your API keys and ask before every query. Results depend on the provider.
- **The audit chain is tamper-evident, not tamper-proof.** Someone with write access to the database could rebuild it. Reports record the chain head hash to help detect this.

## Not provided

- Live acquisition from running systems, mobile device acquisition, cloud acquisition.
- Automatic upload of samples to online scanners. This is deliberate.
- Legal conclusions. Findings of kind *interpretation* or *conclusion* are aids for the examiner, who remains responsible for them.
