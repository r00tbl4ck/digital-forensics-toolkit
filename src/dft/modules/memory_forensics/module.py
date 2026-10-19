"""Memory forensics module: container identification, Volatility 3 plugins, IOC sweep."""
from __future__ import annotations

import re
from pathlib import Path

from dft.core.safety import open_readonly
from dft.core.timeutil import parse_iso
from dft.modules.memory_forensics import interpret
from dft.modules.memory_forensics import volatility as V
from dft.plugins.base import Dependency, ForensicModule, Option

LIMITATIONS = ("Results depend entirely on Volatility 3 and matching symbol tables (ISF). Windows symbols are normally fetched from "
               "Microsoft's symbol server, which DFT disables (--offline) unless 'volatility_allow_symbol_download' is enabled in Settings; "
               "Linux/macOS require an ISF built for the exact kernel (dwarf2json). Memory acquired from a running system is subject to "
               "smear: structures may be inconsistent. Rule-based findings are leads for review, not conclusions.")


class MemoryModule(ForensicModule):
    name = "memory.volatility"
    title = "Memory analysis (Volatility 3)"
    category = "memory"
    description = ("Identifies the memory image format and OS, runs selected Volatility 3 plugins (processes, process tree, command "
                   "lines, network, injected code, services, modules, shell history), applies triage rules and sweeps the image for IOCs. "
                   "Unavailable plugins/symbols are reported, never simulated.")
    input_types = ("memory_dump",)
    output_types = ("findings", "tables", "timeline", "iocs")
    dependencies = (Dependency("volatility3", package="volatility3", purpose="memory analysis framework"),)
    options = (
        Option("os", "choice", "auto", "Target operating system", ["auto", "windows", "linux", "mac"]),
        Option("plugins", "str", "", "Comma-separated Volatility plugin names (blank = default set for the OS)"),
        Option("symbol_dirs", "str", "", "Additional ISF symbol directories (semicolon-separated)"),
        Option("plugin_timeout", "int", 3600, "Per-plugin timeout in seconds"),
        Option("ioc_sweep", "bool", True, "Extract URLs / domains / IPs / e-mails from image strings"),
        Option("ioc_sweep_mb", "int", 2048, "Maximum megabytes to sweep for IOCs"),
    )

    def run(self, ctx):
        r = self.new_result(ctx)
        img = ctx.target
        info = V.identify_memory(img)
        r.add_finding("Memory image format", f"{info['format']}, {info['size']:,} bytes", "info", "observed", **info)
        os_ = ctx.opt("os", "auto")
        if os_ == "auto":
            ctx.progress(2, "detecting operating system")
            os_ = V.guess_os(img)
            r.add_finding("Operating system (heuristic)", f"kernel marker scan suggests: {os_ or 'undetermined'}", "info", "interpretation")
        plugins = [p.strip() for p in str(ctx.opt("plugins") or "").split(",") if p.strip()]
        if not plugins:
            plugins = V.DEFAULT_PLUGINS.get(os_ or "", [])
            if not plugins:
                r.warnings.append("OS could not be determined; choose the 'os' option or list plugins explicitly")
        offline = not ctx.settings.get("volatility_allow_symbol_download", False)
        symdirs = [s for s in str(ctx.opt("symbol_dirs") or "").split(";") if s.strip()]
        runs, results = [], {}
        for i, plug in enumerate(plugins):
            ctx.check_cancel()
            ctx.progress(5 + i * 75 // max(len(plugins), 1), f"volatility {plug}")
            res = V.run_plugin(img, plug, ctx.out_dir("volatility"), offline, symdirs, int(ctx.opt("plugin_timeout", 3600)),
                               cancelled=ctx.cancelled)
            runs.append({"plugin": plug, "ok": res["ok"], "rows": len(res["rows"]), "seconds": res["seconds"], "error": res["error"][:2000]})
            if res["ok"]:
                results[plug] = res["rows"]
                r.add_table(plug, [{k: _cell(v) for k, v in row.items()} for row in res["rows"]])
        r.add_table("plugin_runs", runs)
        r.tool_versions["volatility3"] = V.vol_version() or "not installed"
        r.tool_versions["volatility_offline"] = str(offline)
        failed = [x for x in runs if not x["ok"]]
        for b in results.get("banners.Banners") or []:
            r.add_finding("Kernel banner", str(b.get("Banner", ""))[:300], "info", "observed",
                          hint="build/obtain a matching ISF (dwarf2json) for this exact kernel")
        core = [p for p in plugins if not p.startswith("banners.")]
        if core and all(not x["ok"] for x in runs if x["plugin"] in core):
            r.status = "partial"
            sym = any("symbol" in x["error"].lower() or "unsatisfied" in x["error"].lower() for x in failed)
            r.add_finding("Volatility produced no results", ("All plugins failed. " + ("Required symbol tables/layers were not satisfied: "
                          "supply an ISF for this kernel (Linux/macOS) or enable symbol download (Windows) in Settings. " if sym else "")
                          + f"First error: {failed[0]['error'][:600]}"), "medium", "observed")
        elif failed:
            r.warnings.append(f"{len(failed)} plugin(s) failed: " + ", ".join(x["plugin"] for x in failed))
        rules = interpret.windows(results) if (os_ == "windows" or any(k.startswith("windows.") for k in results)) else []
        rules += interpret.linux(results) if (os_ == "linux" or any(k.startswith("linux.") for k in results)) else []
        for f in rules:
            r.add_finding(f["title"], f["description"], f["severity"], "interpretation", plugin=f["plugin"])
        self._events(r, results)
        self._iocs_from_results(r, results)
        if ctx.opt("ioc_sweep", True):
            ctx.progress(85, "IOC sweep")
            self._sweep(ctx, r, img, int(ctx.opt("ioc_sweep_mb", 2048)) << 20)
        r.add_finding("Limitations", LIMITATIONS, "info", "observed")
        r.summary = {"os": os_, "format": info["format"], "plugins_ok": len(results), "plugins_failed": len(failed),
                     "rule_hits": len(rules), "iocs": len(r.iocs)}
        return r

    def _events(self, r, results):
        for plug, key, label in (("windows.pslist.PsList", "CreateTime", "process_start"), ("windows.pslist.PsList", "ExitTime", "process_exit"),
                                 ("windows.netscan.NetScan", "Created", "socket_created"), ("linux.bash.Bash", "CommandTime", "shell_command"),
                                 ("linux.pslist.PsList", "Creation Time", "process_start")):
            for row in results.get(plug) or []:
                v = row.get(key)
                if not v or not isinstance(v, str):
                    continue
                try:
                    st = parse_iso(v)
                except Exception:
                    continue
                desc = row.get("Command") or f"{row.get('ImageFileName') or row.get('COMM') or row.get('Owner', '')} PID {row.get('PID', '')}"
                if plug.endswith("NetScan"):
                    desc = f"{row.get('Owner')} {row.get('LocalAddr')}:{row.get('LocalPort')} -> {row.get('ForeignAddr')}:{row.get('ForeignPort')}"
                r.add_event(st, "memory", plug, label, str(desc)[:300], f"volatility {plug}")

    def _iocs_from_results(self, r, results):
        from dft.modules.threat_intelligence.ioc import classify_ip
        for row in (results.get("windows.netscan.NetScan") or []) + (results.get("linux.sockstat.Sockstat") or []):
            ip = row.get("ForeignAddr") or row.get("Destination Addr")
            if isinstance(ip, str) and ip not in ("*", "0.0.0.0", "::", "") and classify_ip(ip) in ("public", "documentation"):
                r.add_ioc("ipv6" if ":" in ip else "ipv4", ip, f"memory socket owned by {row.get('Owner') or row.get('Process') or ''}")
        for row in results.get("windows.cmdline.CmdLine") or []:
            from dft.modules.threat_intelligence.ioc import extract_iocs
            for i in extract_iocs(str(row.get("Args") or ""), include_private=False, limit=20):
                if i["type"] in ("url", "domain", "ipv4"):
                    r.add_ioc(i["type"], i["value"], f"command line of PID {row.get('PID')}")

    def _sweep(self, ctx, r, img: Path, limit: int):
        from dft.modules.threat_intelligence.ioc import extract_iocs
        rx = re.compile(rb"[\x20-\x7e]{8,}")
        counts = {}
        with open_readonly(img) as fh:
            done = 0
            while done < limit:
                ctx.check_cancel()
                chunk = fh.read(16 << 20)
                if not chunk:
                    break
                text = "\n".join(m.group().decode("ascii") for m in rx.finditer(chunk) if b"http" in m.group() or b"." in m.group())
                for i in extract_iocs(text, include_private=False, limit=5000):
                    if i["type"] in ("url", "email", "ipv4"):
                        key = (i["type"], i["value"])
                        counts[key] = counts.get(key, 0) + 1
                done += len(chunk)
                ctx.progress(85 + 14 * done // max(min(limit, img.stat().st_size), 1), "IOC sweep")
        rows = sorted(({"type": t, "value": v, "occurrences": n} for (t, v), n in counts.items()), key=lambda x: -x["occurrences"])
        r.add_table("memory_strings_iocs", rows[:20000])
        for row in rows[:2000]:
            r.add_ioc(row["type"], row["value"], "string in memory image (context unknown - may be cache/benign)")


def _cell(v):
    if isinstance(v, (dict, list)):
        import json
        return json.dumps(v)[:2000]
    return v


MODULES = [MemoryModule]
