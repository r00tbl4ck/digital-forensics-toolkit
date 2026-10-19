"""File-system forensics modules."""
from __future__ import annotations

import stat
from collections import defaultdict
from pathlib import Path

from dft.core.hashing import hash_file
from dft.core.timeutil import from_unix
from dft.modules.file_forensics import binary, carving
from dft.modules.file_forensics.identify import block_entropy, file_entropy, identify_file
from dft.modules.file_forensics.scanner import file_record, suspicious_reasons, walk
from dft.plugins.base import Dependency, ForensicModule, Option


def _strip(rec):
    return {k: v for k, v in rec.items() if not k.startswith("_")}


class FileIdentify(ForensicModule):
    name = "file.identify"
    title = "File identification & metadata"
    category = "file"
    description = "Magic-byte identification, extension mismatch, hashes (MD5/SHA-1/SHA-256/SHA-512/BLAKE2b), entropy, permissions, ownership and timestamps of a single file."
    input_types = ("file", "any")
    output_types = ("findings", "tables", "timeline", "iocs")
    dependencies = (Dependency("magic", required=False, package="python-magic", purpose="libmagic cross-check"),)

    def run(self, ctx):
        r = self.new_result(ctx)
        p = ctx.target
        if p.is_dir():
            r.status = "error"
            r.errors.append("file.identify expects a file; use file.scan for directories")
            return r
        ctx.progress(5, "identifying")
        rec = file_record(p, None, do_hash=False, do_entropy=True)
        hashes = hash_file(p, ("md5", "sha1", "sha256", "sha512", "blake2b"), cancelled=ctx.cancelled)
        info = identify_file(p)
        r.summary = {"type": info["type"], "mime": info.get("mime"), "size": rec["size"], "entropy": rec.get("entropy"),
                     "extension_mismatch": info["extension_mismatch"], **hashes}
        r.add_finding("File hashes", "Cryptographic hashes of the analysed bytes", kind="observed", **hashes)
        r.add_finding("Identified file type", f"{info['type']} ({info.get('mime')})", kind="observed",
                      magic=info.get("magic_hex"), libmagic=info.get("libmagic", "n/a"), subtype=info.get("subtype", ""))
        for sev, why in suspicious_reasons(rec):
            r.add_finding("Suspicious indicator", why, severity=sev, kind="interpretation")
        r.add_table("metadata", [{"field": k, "value": v} for k, v in {**_strip(rec), **hashes}.items()], ["field", "value"])
        ent = block_entropy(p, 4096, 512)
        r.add_table("entropy_profile", [{"block": i, "entropy": round(e, 4)} for i, e in enumerate(ent)], ["block", "entropy"])
        for k, lbl in (("mtime", "modified"), ("atime", "accessed"), ("ctime", "metadata changed")):
            st = rec["_stat"]
            ns = getattr(st, f"st_{k}_ns")
            r.add_event(from_unix(ns / 1e9, "us"), "file", "filesystem stat", f"file_{lbl.replace(' ', '_')}",
                        f"{p.name} {lbl}", str(p))
        for h in ("md5", "sha1", "sha256"):
            r.add_ioc(h, hashes[h], f"hash of {p.name}")
        ctx.progress(100, "done")
        return r


class FileScan(ForensicModule):
    name = "file.scan"
    title = "Recursive directory scan"
    category = "file"
    description = ("Recursive scan of a directory or mounted/extracted file system: identification, extension mismatch, hidden files, "
                   "permissions, ownership, MAC(B) timestamps, hashes, entropy, duplicates and suspicious-file heuristics.")
    input_types = ("directory", "browser_db", "mobile_backup")
    output_types = ("findings", "tables", "timeline", "iocs")
    options = (Option("hash", "bool", True, "Compute MD5/SHA-1/SHA-256 for every file"),
               Option("entropy", "bool", True, "Compute entropy for every file (first 16 MiB)"),
               Option("max_files", "int", 200000, "Stop after this many files"),
               Option("timeline", "bool", True, "Emit M/A/C timeline events"))

    def run(self, ctx):
        r = self.new_result(ctx)
        root = ctx.target
        if not root.is_dir():
            r.status = "error"
            r.errors.append("file.scan expects a directory")
            return r
        files = list(walk(root, max_files=int(ctx.opt("max_files"))))
        rows, by_hash, susp = [], defaultdict(list), []
        cats = defaultdict(int)
        hidden = mism = 0
        for i, f in enumerate(files):
            ctx.check_cancel()
            if i % 50 == 0:
                ctx.progress(int(i * 95 / max(len(files), 1)), f"scanning {i}/{len(files)}")
            try:
                rec = file_record(f, root, bool(ctx.opt("hash")), bool(ctx.opt("entropy")))
            except (OSError, ValueError) as exc:
                r.warnings.append(f"{f}: {exc}")
                continue
            if rec.get("sha256"):
                by_hash[rec["sha256"]].append(rec["path"])
            cats[rec.get("category") or "unknown"] += 1
            hidden += rec["hidden"]
            mism += rec["extension_mismatch"]
            reasons = suspicious_reasons(rec)
            rec["indicators"] = "; ".join(x[1] for x in reasons)
            for sev, why in reasons:
                susp.append({"path": rec["path"], "severity": sev, "indicator": why, "type": rec["type"]})
            if ctx.opt("timeline"):
                st = rec["_stat"]
                for k, lbl in (("mtime", "file_modified"), ("atime", "file_accessed"), ("ctime", "file_metadata_changed")):
                    r.add_event(from_unix(getattr(st, f"st_{k}_ns") / 1e9, "us"), "file", "filesystem stat", lbl, rec["path"], str(f))
            rows.append(_strip(rec))
        r.add_table("files", rows, ["path", "size", "type", "subtype", "category", "extension", "extension_mismatch", "hidden",
                                    "mode", "owner", "group", "mtime", "atime", "ctime", "btime", "md5", "sha1", "sha256",
                                    "entropy", "setuid", "setgid", "indicators"])
        dups = [{"sha256": h, "count": len(ps), "paths": " | ".join(ps)} for h, ps in by_hash.items() if len(ps) > 1]
        r.add_table("duplicates", dups, ["sha256", "count", "paths"])
        r.add_table("suspicious", susp, ["severity", "path", "indicator", "type"])
        sizes = sorted(rows, key=lambda x: -x["size"])[:50]
        r.add_table("largest_files", [{"path": x["path"], "size": x["size"], "type": x["type"]} for x in sizes])
        r.add_table("categories", [{"category": k, "files": v} for k, v in sorted(cats.items(), key=lambda kv: -kv[1])])
        r.summary = {"files": len(rows), "duplicates_groups": len(dups), "hidden": hidden, "extension_mismatches": mism,
                     "suspicious_indicators": len(susp), "total_bytes": sum(x["size"] for x in rows)}
        r.add_finding("Scan statistics", f"{len(rows)} files scanned", kind="observed", **r.summary)
        for s in susp:
            if s["severity"] in ("medium", "high"):
                r.add_finding(f"Suspicious file: {s['path']}", s["indicator"], s["severity"], "interpretation", path=s["path"])
        if len(files) >= int(ctx.opt("max_files")):
            r.status = "partial"
            r.warnings.append("max_files limit reached; scan incomplete")
        r.warnings.append("Deleted-file recovery is not possible from a logical directory; use disk.filesystem on a disk image.")
        ctx.progress(100, "done")
        return r


class FileCarve(ForensicModule):
    name = "file.carve"
    title = "File carving"
    category = "file"
    description = "Signature-based carving (JPEG, PNG, GIF, PDF, ZIP/DOCX, PE, ELF, MP4, SQLite, BMP) with structure-aware end detection."
    input_types = ("file", "disk_image", "memory_dump", "removable_media_image")
    output_types = ("findings", "tables", "artifacts")
    options = (Option("types", "str", "", "Comma-separated carve types (empty = all): " + ",".join(t.name for t in carving.CARVE_TYPES)),
               Option("max_files", "int", 5000, "Maximum carved files"),
               Option("start", "int", 0, "Start offset (bytes)"),
               Option("end", "int", 0, "End offset (0 = end of file)"),
               Option("ranges", "str", "", "Explicit byte ranges 'a-b,c-d' (e.g. unallocated space from disk.layout)"))

    def run(self, ctx):
        r = self.new_result(ctx)
        types = [t.strip() for t in str(ctx.opt("types") or "").split(",") if t.strip()] or None
        size = ctx.target.stat().st_size
        ranges = None
        if ctx.opt("ranges"):
            ranges = [tuple(int(x, 0) for x in part.split("-")) for part in str(ctx.opt("ranges")).split(",") if part]
        elif ctx.opt("start") or ctx.opt("end"):
            ranges = [(int(ctx.opt("start")), int(ctx.opt("end")) or size)]
        out = ctx.out_dir("carved")
        res = carving.carve(ctx.target, out, types, ranges, int(ctx.opt("max_files")), cancelled=ctx.cancelled,
                            progress=lambda p: ctx.progress(p * 0.95, "carving"))
        for x in res:
            x["identified_as"] = identify_file(x["file"])["type"]
            r.artifacts.append({"path": x["file"], "description": f"carved {x['type']} @ {x['offset_hex']}", "sha256": x["sha256"]})
        r.add_table("carved_files", res, ["offset_hex", "type", "identified_as", "size", "end_method", "sha256", "file"])
        by = defaultdict(int)
        for x in res:
            by[x["type"]] += 1
        r.summary = {"carved": len(res), "by_type": dict(by), "output_dir": str(out), "scanned_bytes": size}
        r.add_finding("Carving results", f"{len(res)} file(s) carved to {out}", kind="extracted", by_type=dict(by))
        trunc = [x for x in res if x["end_method"].startswith("max-size")]
        if trunc:
            r.add_finding("Possibly truncated/fragmented carves", f"{len(trunc)} carved file(s) had no detectable end; "
                          "contents may include unrelated data", "low", "interpretation")
        ctx.progress(100, "done")
        return r


class FileCompare(ForensicModule):
    name = "file.compare"
    title = "Binary comparison / diff"
    category = "file"
    description = "Byte-level comparison of two files: hashes, size difference and differing byte ranges."
    input_types = ("file", "any")
    options = (Option("other", "path", "", "Second file to compare with (required)"),)

    def run(self, ctx):
        r = self.new_result(ctx)
        other = Path(str(ctx.opt("other") or ""))
        if not other.is_file():
            r.status = "error"
            r.errors.append("option 'other' must name an existing file")
            return r
        ha = hash_file(ctx.target, ("sha256",))["sha256"]
        hb = hash_file(other, ("sha256",))["sha256"]
        d = binary.binary_diff(ctx.target, other)
        r.summary = {"identical": d["identical"], "sha256_a": ha, "sha256_b": hb, "size_a": d["size_a"], "size_b": d["size_b"],
                     "diff_ranges": len(d["diff_ranges"]), "differing_bytes": d["differing_bytes_in_common_length"]}
        r.add_finding("Comparison result", "Files are identical" if d["identical"] else
                      f"{len(d['diff_ranges'])} differing range(s), {d['differing_bytes_in_common_length']} bytes differ "
                      f"in the common length; size difference {d['size_difference']}", kind="observed", **r.summary)
        r.add_table("diff_ranges", [{"offset": o, "offset_hex": f"0x{o:x}", "length": n} for o, n in d["diff_ranges"]])
        return r


MODULES = [FileIdentify, FileScan, FileCarve, FileCompare]
