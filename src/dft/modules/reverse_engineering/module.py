"""Reverse-engineering and dynamic-analysis modules.

* ``re.static``   - disassembly, functions, call graph, API/string cross-references,
                    recursive payload extraction and optional Ghidra decompilation.
* ``dynamic.analyze`` - behavioural analysis with a selectable execution mode:
    - ``emulation``: CPU emulation (Speakeasy); the sample never executes natively.
    - ``vm``: real execution inside a disposable, isolation-checked Windows VM.
"""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from dft.core.hashing import hash_file
from dft.core.timeutil import parse_iso
from dft.plugins.base import Dependency, ForensicModule, Option

GROUPS = None


def _plausible(t: str, v: str) -> bool:
    """Drop short pseudo-domains that random bytes in binaries produce (e.g. 'a.pe')."""
    if t != "domain":
        return True
    labels = v.split(".")
    return len(v) >= 7 and len(labels[-2]) >= 3 if len(labels) >= 2 else False


def _add_iocs(r, items, context):
    have = {(i.ioc_type, i.value) for i in r.iocs}
    for i in items:
        if i["type"] in ("url", "domain", "ipv4", "ipv6", "email") and _plausible(i["type"], i["value"]) \
                and (i["type"], i["value"]) not in have:
            have.add((i["type"], i["value"]))
            r.add_ioc(i["type"], i["value"], context)


def _groups():
    global GROUPS
    if GROUPS is None:
        from dft.modules.malware_analysis.pe_analysis import SUSPICIOUS_APIS
        GROUPS = {a.lower(): g for g, apis in SUSPICIOUS_APIS.items() for a in apis}
    return GROUPS


class ReverseEngineering(ForensicModule):
    name = "re.static"
    title = "Reverse engineering (disassembly, payloads, decompiler)"
    category = "malware"
    description = ("Recursive-descent disassembly (Capstone) with functions, basic blocks, call graph and cross-references to "
                   "imported APIs and strings; recursive extraction of embedded executables, XOR-encoded executables, PE "
                   "resources, overlays and archives; optional Ghidra headless decompilation. Static only.")
    input_types = ("executable", "file")
    output_types = ("findings", "tables", "iocs", "artifacts")
    dependencies = (Dependency("capstone", purpose="disassembly"), Dependency("pefile", purpose="PE parsing"),
                    Dependency("elftools", package="pyelftools", purpose="ELF parsing"))
    options = (Option("max_functions", "int", 20000, "Maximum number of functions to analyse"),
               Option("prologue_scan", "bool", True, "Also find functions by common prologues (x86/x64)"),
               Option("extract_payloads", "bool", True, "Recursively extract embedded payloads"),
               Option("max_depth", "int", 6, "Maximum payload nesting depth"),
               Option("xor_scan", "bool", True, "Look for single-byte-XOR encoded executables"),
               Option("zip_passwords", "str", "", "Known archive passwords to try (comma-separated; nothing is brute-forced)"),
               Option("ghidra", "bool", False, "Decompile with Ghidra headless (slow on first run; cached per sample)"),
               Option("ghidra_max_functions", "int", 300, "Functions to decompile in the first Ghidra run"),
               Option("raw_arch", "choice", "x86", "Architecture for raw shellcode blobs", ["x86", "x64", "arm", "arm64"]))

    def run(self, ctx):
        from dft.re.binary import load
        from dft.re.disasm import Disassembler
        r = self.new_result(ctx)
        p = ctx.target
        if not p.is_file():
            r.status = "error"
            r.errors.append("re.static expects a file")
            return r
        hashes = hash_file(p, ("md5", "sha256"))
        ctx.progress(3, "loading binary")
        b = load(p, raw_arch=ctx.opt("raw_arch"))
        r.warnings.extend(b.warnings)
        ctx.progress(5, "disassembling")
        d = Disassembler(b, int(ctx.opt("max_functions")), bool(ctx.opt("prologue_scan"))).analyze(ctx.progress, ctx.cancelled)
        r.warnings.extend(w for w in d.warnings if w not in r.warnings)
        r.summary = {"format": b.format, "arch": b.arch, "entry": f"0x{b.entry:x}" if b.entry is not None else None,
                     "image_base": f"0x{b.image_base:x}", "functions": len(d.functions), "imports": len(b.imports),
                     "exports": len(b.exports), "strings": len(d.strings), **hashes}
        r.add_finding("Disassembly", f"{b.format} {b.arch}: {len(d.functions)} functions, "
                      f"{sum(f.insn_count for f in d.functions.values()):,} instructions decoded", kind="observed",
                      truncated=d.truncated)
        r.add_table("functions", d.summary_rows())
        r.add_table("sections", [{"name": s.name, "address": f"0x{s.va:x}", "size": s.size, "file_offset": s.file_offset,
                                  "executable": s.executable} for s in b.sections])
        from dft.re.langdetect import detect
        with open(p, "rb") as fh:
            langs = detect(fh.read(), b)
        r.add_table("language", [x.row() for x in langs])
        r.summary["language"] = ", ".join(f"{x.language} ({x.toolchain})" for x in langs)
        r.add_finding("Source language / toolchain", "; ".join(f"{x.language} - {x.toolchain} ({x.confidence} confidence): "
                                                                 f"{', '.join(x.evidence[:4])}" for x in langs)
                      + ". Heuristic, based on compiler traces; the original source code itself is not recoverable from native code.",
                      kind="interpretation", languages=[x.row() for x in langs])
        # API cross-references grouped by capability
        groups = _groups()
        api_rows, by_group = [], defaultdict(set)
        for api, refs in d.xrefs.items():
            if not isinstance(api, str):
                continue
            fn = api.split("!")[-1]
            g = groups.get(fn.lower(), "")
            for site, func, kind in refs:
                api_rows.append({"api": api, "group": g, "function": d.functions[func].name if func in d.functions else f"0x{func:x}",
                                 "function_address": f"0x{func:x}", "call_site": f"0x{site:x}", "kind": kind})
                if g:
                    by_group[g].add(func)
        r.add_table("api_xrefs", sorted(api_rows, key=lambda x: (x["group"] == "", x["group"], x["api"])))
        for g, funcs in sorted(by_group.items()):
            names = sorted(d.functions[f].name if f in d.functions else f"0x{f:x}" for f in funcs)
            sev = "high" if g in ("process_injection", "credential_access", "keylogging") else "medium" if g in (
                "persistence", "execution", "network", "crypto", "privilege") else "low"
            r.add_finding(f"Code using {g.replace('_', ' ')} APIs", f"{len(funcs)} function(s): {', '.join(names[:30])}"
                          f"{' …' if len(names) > 30 else ''}", sev, "interpretation", group=g)
        srows = []
        for va, s in d.strings.items():
            refs = d.xrefs.get(va)
            if refs:
                srows.append({"address": f"0x{va:x}", "string": s[:500],
                              "referenced_by": ", ".join(sorted({d.functions[f].name for _, f, _ in refs if f in d.functions}))[:500]})
        r.add_table("string_xrefs", srows)
        r.add_table("call_graph", [{"caller": d.functions[a].name, "callee": d.functions[c].name} for a, c in d.call_graph()])
        # payloads
        if ctx.opt("extract_payloads"):
            ctx.progress(92, "extracting embedded payloads")
            self._payloads(ctx, r)
        if ctx.opt("ghidra"):
            ctx.progress(94, "Ghidra headless analysis")
            self._ghidra(ctx, r)
        from dft.modules.threat_intelligence.ioc import extract_iocs
        _add_iocs(r, extract_iocs("\n".join(s for s in d.strings.values()), limit=2000, include_private=False), "string in sample")
        return r

    def _payloads(self, ctx, r):
        from dft.re.extract import Extractor
        ex = Extractor(ctx.work_dir / "payloads", int(ctx.opt("max_depth")), xor_scan=bool(ctx.opt("xor_scan")),
                       zip_passwords=[x.strip() for x in str(ctx.opt("zip_passwords") or "").split(",") if x.strip()],
                       cancelled=ctx.cancelled)
        ps = ex.run(ctx.target)
        r.warnings.extend(ex.warnings)
        r.add_table("payloads", [{**p.row(), "tree": "  " * p.depth + (p.note.split(";")[0] if p.kind != "root" else "sample")}
                                 for p in ps], ["id", "parent", "depth", "tree", "kind", "type", "size", "offset", "sha256", "md5",
                                                "note", "path"])
        children = [p for p in ps if p.kind != "root"]
        execs = [p for p in children if p.type == "Windows PE executable" or p.type.startswith("ELF")]
        r.summary.update(payloads=len(children), embedded_executables=len(execs))
        for p in children:
            if p.path:
                r.artifacts.append({"path": p.path, "description": f"extracted payload {p.id} ({p.kind}: {p.note[:80]})",
                                    "sha256": p.sha256})
        if execs:
            r.add_finding("Embedded executables", f"{len(execs)} executable(s) found inside the sample: " +
                          "; ".join(f"#{p.id} {p.note[:60]} ({p.size:,} bytes, sha256 {p.sha256[:16]}…)" for p in execs[:15]),
                          "high", "interpretation", sha256=[p.sha256 for p in execs])
            for p in execs:
                r.add_ioc("sha256", p.sha256, f"embedded payload #{p.id}")
        enc = [p for p in children if p.type in ("encrypted",) or "password-protected" in p.note]
        if enc:
            r.add_finding("Password-protected content", f"{len(enc)} encrypted archive member(s) listed but not opened; supply the "
                          "password in the 'zip_passwords' option to extract them", "medium", "extracted",
                          members=[p.note for p in enc[:100]])
        incomplete = [p for p in children if "incomplete" in p.type]
        root_zero = getattr(ex, "zero_tail", 0)
        if incomplete or root_zero > 0.25 * (ps[0].size or 1):
            r.add_finding("Incomplete or zero-filled sample", "Parts of the sample are zero-filled or archives lack their directory; "
                          "the file is probably a partial capture (common for honeypot/network-carved samples). Payloads beyond "
                          "the truncation point cannot be recovered.", "info", "observed", zero_tail_bytes=root_zero)
        if children:
            from dft.modules.threat_intelligence.ioc import extract_iocs
            from dft.modules.file_forensics.binary import extract_strings
            for p in execs[:20]:
                try:
                    data = Path(p.path).read_bytes()
                except OSError:
                    continue
                text = "\n".join(s for _, _, s in extract_strings(data, 6, limit=50000))
                _add_iocs(r, extract_iocs(text, limit=500, include_private=False), f"string in embedded payload #{p.id}")

    def _ghidra(self, ctx, r):
        from dft.re import ghidra
        try:
            res = ghidra.analyze(ctx.target, ctx.settings, int(ctx.opt("ghidra_max_functions")), cancelled=ctx.cancelled,
                                 progress=lambda p, m: ctx.progress(95, m))
        except ghidra.GhidraUnavailable as exc:
            r.warnings.append(str(exc))
            return
        except Exception as exc:
            r.status = "partial"
            r.errors.append(f"Ghidra: {type(exc).__name__}: {exc}"[:2000])
            return
        r.tool_versions["ghidra"] = ghidra.version(ctx.settings) or "unknown"
        funcs = res["functions"]
        dec = [f for f in funcs if f.get("c")]
        r.summary.update(ghidra_functions=len(funcs), decompiled=len(dec), ghidra_project=res["project"])
        r.add_table("decompiled", [{"address": f"0x{f['entry']:x}", "name": f["name"], "signature": f["signature"],
                                    "size": f["size"], "calls": ", ".join(f.get("calls") or [])[:500],
                                    "c": (f.get("c") or f.get("error") or "")[:20000]} for f in funcs if not f.get("external")])
        r.add_finding("Ghidra decompilation", f"{len(dec)} of {len(funcs)} functions decompiled (Ghidra {r.tool_versions['ghidra']}, "
                      f"{res['meta'].get('language')})", kind="extracted", cached=res["cached"])


class DynamicAnalysis(ForensicModule):
    name = "dynamic.analyze"
    title = "Dynamic analysis (emulation or VM sandbox)"
    category = "malware"
    description = ("Runs the sample and records its behaviour. Mode 'emulation' interprets the code in a CPU emulator (Speakeasy) "
                   "with a simulated Windows environment - nothing executes natively, results can be partial. Mode 'vm' "
                   "executes the sample inside a disposable libvirt Windows VM that is isolation-checked before and reverted "
                   "after every run.")
    input_types = ("executable", "file")
    output_types = ("findings", "tables", "iocs", "events", "artifacts")
    dependencies = (Dependency("speakeasy", required=False, package="speakeasy-emulator", purpose="emulation mode"),
                    Dependency("virsh", kind="executable", required=False, package="libvirt", purpose="VM mode"))
    options = (Option("mode", "choice", "emulation", "Execution mode: emulation (safe, partial) or vm (real execution in a "
                      "disposable VM)", ["emulation", "vm"]),
               Option("timeout", "int", 60, "Seconds to emulate / run"),
               Option("api_limit", "int", 10000, "Emulation: maximum API calls per run"),
               Option("run_exports", "bool", True, "Emulation: also run DLL exports"),
               Option("shellcode_arch", "choice", "", "Emulation: treat the file as raw shellcode for this architecture",
                      ["", "x86", "x64"]),
               Option("arguments", "str", "", "Command-line arguments for the sample (VM mode)"))

    def run(self, ctx):
        r = self.new_result(ctx)
        if not ctx.target.is_file():
            r.status = "error"
            r.errors.append("dynamic.analyze expects a file")
            return r
        mode = ctx.opt("mode")
        r.summary = {"mode": mode, **hash_file(ctx.target, ("md5", "sha256"))}
        if mode == "vm":
            res = self._vm(ctx, r)
        else:
            res = self._emulate(ctx, r)
        if res is None:
            return r
        self._report(ctx, r, res)
        return r

    def _emulate(self, ctx, r):
        from dft.re import emulate
        ok, why = emulate.available()
        if not ok:
            r.status = "unavailable"
            r.errors.append(why)
            return None
        r.tool_versions["emulator"] = why
        res = emulate.emulate(ctx.target, ctx.work_dir, timeout=int(ctx.opt("timeout")), api_limit=int(ctx.opt("api_limit")),
                              run_exports=bool(ctx.opt("run_exports")), shellcode_arch=ctx.opt("shellcode_arch") or None,
                              cancelled=ctx.cancelled)
        r.add_table("runs", res["runs"])
        stopped = [x for x in res["runs"] if x["stopped_by"]]
        if stopped or res["errors"]:
            r.status = "partial"
            r.add_finding("Emulation incomplete", "The emulator could not follow the whole program: " +
                          "; ".join([f"run {x['run']} stopped by {x['stopped_by']} after {x['instructions']} instructions"
                                     for x in stopped] + res["errors"])[:1500] +
                          ". Behaviour after this point was NOT observed; consider VM mode.", "info", "observed")
        r.add_finding("Emulation environment", "Code was interpreted by a CPU emulator with a simulated Windows environment; "
                      "network replies, files and registry are simulated. Nothing was executed natively.", "info", "observed",
                      engine=res["engine"])
        return res

    def _vm(self, ctx, r):
        from dft.re import vmsandbox as V
        cfg = V.VMConfig.from_settings(ctx.settings)
        cfg.timeout = int(ctx.opt("timeout")) if ctx.options.get("timeout") else cfg.timeout
        ready = V.check_readiness(cfg)
        r.add_table("vm_readiness", ready.rows())
        if not ready.ready:
            r.status = "unavailable"
            r.errors.append("VM sandbox not ready: " + "; ".join(ready.reasons()))
            r.add_finding("VM sandbox not ready", "The sample was NOT executed. " + "; ".join(ready.reasons()), "info", "observed")
            return None
        res = V.run(ctx.target, ctx.work_dir, cfg, ctx.opt("arguments") or "", ctx.progress, ctx.cancelled)
        r.tool_versions["vm"] = f"libvirt domain {cfg.domain} snapshot {cfg.snapshot}"
        r.add_table("vm_log", [{"step": line} for line in res["log"]])
        for a in res["artifacts"]:
            r.artifacts.append({"path": a, "description": f"VM sandbox output {Path(a).name}"})
        if res["errors"]:
            r.status = "partial"
            r.warnings.extend(res["errors"])
        r.add_finding("VM execution", f"Sample executed in VM '{cfg.domain}' as {res.get('run_as')} for {cfg.timeout}s from snapshot "
                      f"'{cfg.snapshot}'; the VM was reverted afterwards.", "info", "observed")
        if res.get("pcap"):
            try:
                from dft.plugins.base import AnalysisContext
                from dft.plugins.registry import get_registry
                net = get_registry().get("network.pcap").execute(AnalysisContext(res["pcap"], {}, ctx.work_dir / "pcap"))
                for t in net.tables:
                    if t.name in ("conversations", "dns_queries", "http_requests", "tls", "detections"):
                        r.add_table(f"network_{t.name}", t.rows, t.columns)
                for f in net.findings:
                    if f.kind == "interpretation":
                        r.findings.append(f)
            except Exception as exc:
                r.warnings.append(f"capture not analysed: {exc}")
        return res

    def _report(self, ctx, r, res):
        from dft.re.behaviour import assess, iocs
        events = res["events"]
        cats = defaultdict(int)
        for e in events:
            cats[e["category"]] += 1
        r.summary.update(events=len(events), **{f"{k}_events": v for k, v in sorted(cats.items())},
                         dropped_files=len(res.get("dropped") or []))
        cols = ["seq", "time", "tick", "pid", "tid", "category", "event", "api", "target", "value"]
        r.add_table("behaviour", [{k: e.get(k) for k in cols} for e in events], cols)
        r.add_table("api_calls", [{"seq": e["seq"], "pid": e["pid"], "tid": e["tid"], "pc": e["pc"], "api": e["api"],
                                   "arguments": "; ".join(f"{a.get('name')}={a.get('display')}" for a in e["details"].get("args") or [])[:1000],
                                   "return": e["details"].get("return_value")} for e in events if e["category"] == "api"])
        for cat in ("file", "registry", "network", "process", "memory"):
            rows = [{"seq": e["seq"], "time": e.get("time"), "event": e["event"], "target": e["target"], "value": e["value"]}
                    for e in events if e["category"] == cat]
            if rows:
                r.add_table(cat, rows)
        if res.get("dropped"):
            r.add_table("dropped_files", res["dropped"])
            for d in res["dropped"]:
                r.artifacts.append({"path": d["file"], "description": f"file written by sample: {d.get('emulated_path') or d.get('guest_path')}",
                                    "sha256": d["sha256"]})
                r.add_ioc("sha256", d["sha256"], f"file dropped at run time: {d.get('emulated_path') or d.get('guest_path')}")
        if res.get("memory_regions"):
            r.add_table("memory_regions", res["memory_regions"])
            for m in res["memory_regions"]:
                r.artifacts.append({"path": m["file"], "description": f"memory region {m['base']} ({m['tag']})", "sha256": m["sha256"]})
        for f in assess(events, res.get("sample_pid")):
            r.add_finding(f["title"], f["description"], f["severity"], f["kind"],
                          evidence=[{k: e.get(k) for k in ("seq", "event", "api", "target", "value")} for e in f["evidence"][:20]])
        for i in iocs(events):
            r.add_ioc(i["type"], i["value"], i["context"])
        for e in events:
            if e.get("time"):
                r.add_event(parse_iso(e["time"]),
                            f"dynamic.{r.summary['mode']}", e["category"], e["event"], f"{e['target']} {e['value']}".strip()[:500])
        if not events:
            r.add_finding("No behaviour observed", "The run produced no recorded behaviour. This does not mean the sample is "
                          "benign: it may need arguments, a specific environment, user interaction, or detect analysis.",
                          "info", "observed")


MODULES = [ReverseEngineering, DynamicAnalysis]
