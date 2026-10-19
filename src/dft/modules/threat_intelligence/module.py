"""IOC extraction module: pulls indicators out of any file or directory."""
from __future__ import annotations

from pathlib import Path

from dft.modules.file_forensics.binary import strings_from_file
from dft.modules.file_forensics.signatures import looks_like_text
from dft.modules.threat_intelligence.ioc import classify_ip, domain_is_suspicious, extract_iocs
from dft.plugins.base import ForensicModule, Option


class IOCExtractModule(ForensicModule):
    name = "ioc.extract"
    title = "IOC extraction"
    category = "threat_intelligence"
    description = ("Extracts IPv4/IPv6 addresses, domains, URLs, e-mail addresses, MD5/SHA-1/SHA-256 hashes, Windows file paths, "
                   "registry keys and filenames from text and binary files (ASCII + UTF-16 strings). Defanged notation is refanged. "
                   "No network lookups are performed.")
    input_types = ("any",)
    output_types = ("findings", "tables", "iocs")
    options = (Option("include_private", "bool", False, "Include private / loopback IP addresses"),
               Option("max_mb_per_file", "int", 256, "Maximum megabytes read per file"),
               Option("max_files", "int", 20000, "Maximum files when the target is a directory"))

    def run(self, ctx):
        r = self.new_result(ctx)
        t = ctx.target
        files = [t] if t.is_file() else [p for p in sorted(t.rglob("*")) if p.is_file() and not p.is_symlink()][: int(ctx.opt("max_files", 20000))]
        rows, seen = [], {}
        limit = int(ctx.opt("max_mb_per_file", 256)) << 20
        for n, f in enumerate(files):
            ctx.check_cancel()
            ctx.progress(n * 100 // max(len(files), 1), f.name)
            try:
                with open(f, "rb") as fh:
                    head = fh.read(8192)
                if looks_like_text(head):
                    with open(f, "rb") as fh:
                        text = fh.read(limit).decode("utf-8", "replace")
                else:
                    text = "\n".join(s for _, _, s in strings_from_file(f, 6, True, 500000, limit))
            except OSError as exc:
                r.warnings.append(f"{f}: {exc}")
                continue
            rel = str(f.relative_to(t)) if f != t else f.name
            for i in extract_iocs(text, include_private=bool(ctx.opt("include_private", False))):
                key = (i["type"], i["value"])
                if key in seen:
                    seen[key]["files"] += 1
                    continue
                note = ""
                if i["type"] in ("ipv4", "ipv6"):
                    note = classify_ip(i["value"])
                elif i["type"] == "domain":
                    reasons = domain_is_suspicious(i["value"])
                    note = ("suspicious: " + ", ".join(reasons)) if reasons else ""
                row = {"type": i["type"], "value": i["value"], "first_file": rel, "files": 1, "note": note,
                       "refanged_from": i.get("refanged_from", "")}
                seen[key] = row
                rows.append(row)
                if i["type"] not in ("filename",):
                    r.add_ioc(i["type"], i["value"], f"extracted from {rel}")
        r.add_table("iocs", rows)
        by = {}
        for x in rows:
            by[x["type"]] = by.get(x["type"], 0) + 1
        r.summary = {"files": len(files), "iocs": len(rows), **by}
        sus = [x for x in rows if x["note"].startswith("suspicious")]
        if sus:
            r.add_finding("Suspicious domains", ", ".join(x["value"] for x in sus[:20]), "medium", "interpretation")
        r.add_finding("Indicators extracted", ", ".join(f"{v} {k}" for k, v in sorted(by.items())) or "none", "info", "extracted")
        return r


MODULES = [IOCExtractModule]
