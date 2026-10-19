"""Disk forensics modules (pytsk3 + native partition parsing)."""
from __future__ import annotations

import hashlib
import string

from dft.modules.disk_forensics import partitions as pt
from dft.modules.disk_forensics.image import open_image
from dft.plugins.base import Dependency, ForensicModule, Option

TSK = Dependency("pytsk3", package="pytsk3", purpose="The Sleuth Kit file-system access")
EWF = Dependency("pyewf", required=False, package="libewf-python", purpose="E01/EWF image support")


def _layout(img, scan_lost=True):
    read = img.read
    mbr = pt.parse_mbr(read)
    gpt = pt.parse_gpt(read)
    parts = gpt["partitions"] if gpt["present"] else [p for p in mbr["partitions"]]
    for p in parts:
        if p["type"].startswith("Extended") or p["type"] == "GPT protective":
            p["filesystem"] = None
            continue
        boot = read(p["start"], 2048)
        p["filesystem"] = pt.identify_fs(boot, boot[1024:2048])
    if not parts:  # unpartitioned volume (e.g. a USB stick formatted without a table, or a partition image)
        boot = read(0, 2048)
        fs = pt.identify_fs(boot, boot[1024:2048])
        if fs:
            parts = [{"slot": "-", "scheme": "none (volume image)", "type": fs, "start_lba": 0, "sectors": img.size // 512,
                      "start": 0, "length": img.size, "filesystem": fs, "hidden_type": False}]
    gaps = pt.unallocated_gaps(parts, img.size) if parts else []
    lost = pt.scan_for_lost_partitions(read, gaps) if scan_lost and gaps else []
    return mbr, gpt, parts, gaps, lost


class DiskLayout(ForensicModule):
    name = "disk.layout"
    title = "Disk image layout (MBR/GPT/volumes)"
    category = "disk"
    description = ("Loads raw/split/E01 images read-only; parses MBR (incl. extended/EBR), GPT (with CRC checks), identifies file "
                   "systems, computes unpartitioned space and scans it for deleted/lost partitions. Verifies E01 stored hashes.")
    input_types = ("disk_image", "removable_media_image", "file")
    output_types = ("findings", "tables")
    dependencies = (EWF,)
    options = (Option("scan_lost", "bool", True, "Scan unpartitioned gaps for lost/deleted partitions"),
               Option("verify_ewf", "bool", True, "Recompute EWF media MD5 and compare with stored value"))

    def run(self, ctx):
        r = self.new_result(ctx)
        img = open_image(ctx.target)
        try:
            meta = img.metadata()
            mbr, gpt, parts, gaps, lost = _layout(img, bool(ctx.opt("scan_lost")))
            ctx.progress(50, "layout parsed")
            r.summary = {"image_format": meta["format"], "media_size": img.size, "partition_scheme": "GPT" if gpt["present"] else
                         ("MBR" if mbr["present"] and mbr["partitions"] else "none"), "partitions": len(parts),
                         "unpartitioned_gaps": len(gaps), "lost_partition_candidates": len(lost)}
            r.add_finding("Image information", f"{meta['format']} image, {img.size:,} bytes", kind="observed", **meta)
            r.add_table("image_metadata", [{"field": k, "value": v} for k, v in meta.items()], ["field", "value"])
            if mbr["present"]:
                r.add_finding("MBR", f"disk signature {mbr['disk_signature']}, {len(mbr['partitions'])} entries", kind="extracted",
                              disk_signature=mbr["disk_signature"], boot_code_sha256=mbr.get("boot_code_sha256"),
                              boot_code_empty=mbr.get("boot_code_empty"))
            if gpt["present"]:
                r.add_finding("GPT header", f"disk GUID {gpt['disk_guid']}", kind="extracted",
                              **{k: v for k, v in gpt.items() if k != "partitions"})
                if not gpt["header_crc_ok"] or not gpt["entries_crc_ok"]:
                    r.add_finding("GPT CRC mismatch", "GPT header or partition-entry CRC does not validate: table modified or corrupt",
                                  "high", "interpretation")
                if not gpt["backup_header_present"]:
                    r.add_finding("GPT backup header missing", "Backup GPT header not found at the recorded LBA (truncated image or tampering)",
                                  "medium", "interpretation")
            r.add_table("partitions", parts, ["slot", "scheme", "type", "type_id", "type_guid", "name", "filesystem", "start_lba",
                                              "sectors", "start", "length", "bootable", "hidden_type", "unique_guid", "attributes"])
            r.add_table("unpartitioned_space", [{**g, "start_hex": hex(g["start"]), "end_hex": hex(g["end"])} for g in gaps])
            r.add_table("lost_partition_candidates", lost)
            for p in parts:
                if p.get("hidden_type"):
                    r.add_finding("Hidden partition type", f"Partition {p['slot']} uses hidden type {p['type']}", "medium", "interpretation", partition=p)
                if p.get("filesystem") in ("BitLocker", "LUKS"):
                    r.add_finding("Encrypted volume", f"Partition {p['slot']} contains {p['filesystem']} - content not accessible without keys",
                                  "medium", "observed")
            for lp in lost:
                r.add_finding("Possible deleted/lost partition", f"{lp['filesystem']} boot record at offset {lp['offset']:#x} outside the partition table",
                              "high", "interpretation", **lp)
            if meta.get("stored_md5") and ctx.opt("verify_ewf"):
                ctx.progress(55, "verifying EWF media hash")
                h = hashlib.md5()
                off = 0
                while off < img.size:
                    ctx.check_cancel()
                    b = img.read(off, min(8 << 20, img.size - off))
                    if not b:
                        break
                    h.update(b)
                    off += len(b)
                    ctx.progress(55 + off * 44 // max(img.size, 1), "hashing media")
                ok = h.hexdigest() == meta["stored_md5"].lower()
                r.add_finding("EWF media hash verification", f"computed MD5 {h.hexdigest()} {'matches' if ok else 'DOES NOT MATCH'} stored {meta['stored_md5']}",
                              "info" if ok else "critical", "observed", computed=h.hexdigest(), stored=meta["stored_md5"], ok=ok)
        finally:
            img.close()
        ctx.progress(100, "done")
        return r


class DiskFilesystem(ForensicModule):
    name = "disk.filesystem"
    title = "File-system browser (TSK)"
    category = "disk"
    description = ("Lists every directory entry in each supported file system (NTFS, FAT12/16/32, exFAT, ext2/3/4, HFS+, ISO9660...) "
                   "including deleted entries, with MACB timestamps, slack-space inspection and optional export of deleted files.")
    input_types = ("disk_image", "removable_media_image", "file")
    output_types = ("findings", "tables", "timeline", "artifacts")
    dependencies = (TSK, EWF)
    options = (Option("partition", "str", "all", "Partition slot (from disk.layout) or 'all'"),
               Option("export_deleted", "bool", False, "Export recoverable deleted files to the case work folder"),
               Option("hash_files", "bool", False, "SHA-256 every allocated regular file (slower)"),
               Option("slack", "bool", True, "Inspect file slack for residual data"),
               Option("max_entries", "int", 300000, "Maximum entries per file system"))

    def run(self, ctx):
        from dft.modules.disk_forensics import filesystem as tfs
        from dft.modules.disk_forensics.image import tsk_img
        r = self.new_result(ctx)
        import os
        import time as _time
        old_tz = os.environ.get("TZ")
        os.environ["TZ"] = "UTC"  # TSK converts FAT local times with the host TZ; pin it so values stay as recorded
        if hasattr(_time, "tzset"):
            _time.tzset()
        img = open_image(ctx.target)
        try:
            _, _, parts, _, _ = _layout(img, False)
            sel = str(ctx.opt("partition"))
            targets = [p for p in parts if p.get("filesystem") and (sel == "all" or str(p["slot"]) == sel)]
            if not targets:
                targets = [{"slot": "-", "start": 0, "filesystem": "auto"}]
            ti = tsk_img(img)
            rows, deleted_rows, slack_rows, fsrows = [], [], [], []
            export_dir = ctx.out_dir("recovered_deleted") if ctx.opt("export_deleted") else None
            for pi, p in enumerate(targets):
                try:
                    fs = tfs.open_fs(ti, p["start"])
                except Exception as exc:
                    r.warnings.append(f"partition {p['slot']} ({p.get('filesystem')}): TSK could not open file system: {exc}")
                    continue
                info = tfs.fs_info(fs)
                info["partition"] = p["slot"]
                info["offset"] = p["start"]
                fsrows.append(info)
                n = 0
                for rec, entry in tfs.walk_fs(fs, int(ctx.opt("max_entries")), ctx.cancelled):
                    n += 1
                    if n % 500 == 0:
                        ctx.progress(int((pi + min(n / 20000, 0.95)) * 100 / len(targets)), f"partition {p['slot']}: {n} entries")
                    rec["partition"] = p["slot"]
                    meta = entry.info.meta
                    if ctx.opt("hash_files") and rec["type"] == "file" and not rec["deleted"] and meta and rec["size"] < (1 << 30):
                        try:
                            rec["sha256"] = hashlib.sha256(tfs.read_file(fs, meta.addr)).hexdigest()
                        except Exception as exc:
                            rec["sha256"] = f"error: {exc}"
                    if rec["deleted"]:
                        rec["recoverable"] = bool(meta) and not rec["meta_reallocated"] and rec["size"] > 0
                        if export_dir and rec["recoverable"] and rec["type"] == "file":
                            try:
                                ex = tfs.export_file(fs, meta.addr, export_dir / f"part{p['slot']}", rec["path"])
                                rec["exported_to"] = ex["path"]
                                rec["exported_sha256"] = ex["sha256"]
                                r.artifacts.append({"path": ex["path"], "description": f"recovered deleted file {rec['path']}", "sha256": ex["sha256"]})
                            except Exception as exc:
                                rec["exported_to"] = f"error: {exc}"
                        deleted_rows.append(rec)
                    if ctx.opt("slack") and rec["type"] == "file" and not rec["deleted"] and meta and 0 < rec["size"] < (256 << 20):
                        try:
                            sl = tfs.slack_bytes(fs, entry)
                            nz = len(sl) - sl.count(0)
                            if nz:
                                printable = "".join(chr(c) if chr(c) in string.printable and c >= 32 else "." for c in sl[:200])
                                slack_rows.append({"partition": p["slot"], "path": rec["path"], "slack_size": len(sl),
                                                   "nonzero_bytes": nz, "preview": printable, "slack_sha256": hashlib.sha256(sl).hexdigest()})
                        except Exception:
                            pass
                    is_fat = info["fs_type"].startswith(("FAT", "EXFAT"))
                    for k, et in (("mtime", "modified"), ("atime", "accessed"), ("ctime", "changed"), ("crtime", "created")):
                        if rec.get(k):
                            from dft.core.timeutil import localize, parse_iso
                            st = parse_iso(rec[k])
                            if is_fat and k == "atime":
                                # FAT stores only a local *date* for last access: no time, no zone - keep it as a date
                                from dft.core.timeutil import Stamp
                                st = Stamp(st.utc.replace(hour=0, minute=0, second=0, microsecond=0), f"FAT local date {rec[k][:10]}",
                                           "day", "FAT last-access local DATE only (no time component; not zone-converted)")
                                rec[k] = st.iso()
                            elif is_fat:
                                st = localize(st.utc.replace(tzinfo=None), f"FAT local {rec[k][:19]}", "2s" if k == "mtime" else "10ms",
                                              ctx.source_tz, ctx.evidence.get("source_timezone"))
                                rec[k] = st.iso()
                            else:
                                st.tz_note = "UTC (file-system native)"
                            r.add_event(st, "disk.filesystem", f"{info['fs_type']} metadata", f"file_{et}",
                                        f"{'[DELETED] ' if rec['deleted'] else ''}{rec['path']}", f"partition {p['slot']} inode {rec['inode']}")
                    rows.append(rec)
            cols = ["partition", "path", "type", "size", "deleted", "recoverable", "inode", "mode", "uid", "gid", "mtime", "atime",
                    "ctime", "crtime", "sha256", "exported_to"]
            r.add_table("filesystems", fsrows)
            r.add_table("entries", rows, cols)
            r.add_table("deleted", deleted_rows, cols)
            r.add_table("slack", slack_rows, ["partition", "path", "slack_size", "nonzero_bytes", "preview", "slack_sha256"])
            r.summary = {"filesystems": len(fsrows), "entries": len(rows), "deleted_entries": len(deleted_rows),
                         "recoverable_deleted": sum(1 for x in deleted_rows if x.get("recoverable")),
                         "files_with_slack_data": len(slack_rows)}
            for f in fsrows:
                r.add_finding("File system", f"{f['fs_type']} at offset {f['offset']} (partition {f['partition']})", kind="observed", **f)
            if deleted_rows:
                r.add_finding("Deleted entries present", f"{len(deleted_rows)} deleted directory entries found; "
                              f"{r.summary['recoverable_deleted']} have intact metadata (content may still be overwritten)",
                              "medium", "extracted")
            if slack_rows:
                r.add_finding("Residual data in file slack", f"{len(slack_rows)} file(s) contain non-zero slack bytes", "low", "observed")
            if not fsrows:
                r.status = "error"
                r.errors.append("no supported file system could be opened")
            if any(f["fs_type"].startswith(("FAT", "EXFAT")) for f in fsrows):
                r.warnings.append("FAT/exFAT timestamps are local time of the source system; shown as recorded unless a source timezone is set on the evidence")
        finally:
            img.close()
            if old_tz is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old_tz
            if hasattr(_time, "tzset"):
                _time.tzset()
        ctx.progress(100, "done")
        return r


class DiskUnallocated(ForensicModule):
    name = "disk.unallocated"
    title = "Unallocated space analysis & carving"
    category = "disk"
    description = "Computes unallocated ranges per file system (and unpartitioned gaps), reports their size/entropy and carves files from them."
    input_types = ("disk_image", "removable_media_image")
    output_types = ("findings", "tables", "artifacts")
    dependencies = (TSK, EWF)
    options = (Option("carve", "bool", True, "Carve files from unallocated space"),
               Option("types", "str", "", "Carve types (empty = all)"))

    def run(self, ctx):
        from dft.modules.disk_forensics import filesystem as tfs
        from dft.modules.disk_forensics.image import tsk_img
        from dft.modules.file_forensics import carving
        from dft.modules.file_forensics.identify import shannon_entropy
        r = self.new_result(ctx)
        img = open_image(ctx.target)
        try:
            _, _, parts, gaps, _ = _layout(img, False)
            ranges = [(g["start"], g["end"], "unpartitioned") for g in gaps]
            ti = tsk_img(img)
            for p in parts:
                if not p.get("filesystem"):
                    continue
                try:
                    fs = tfs.open_fs(ti, p["start"])
                except Exception as exc:
                    r.warnings.append(f"partition {p['slot']}: {exc}")
                    continue
                ctx.progress(10, f"mapping allocation in partition {p['slot']}")
                for a, b in tfs.unallocated_ranges(fs, p["start"], cancelled=ctx.cancelled):
                    ranges.append((a, b, f"partition {p['slot']} unallocated"))
            rows = []
            for a, b, src in ranges:
                sample = img.read(a, min(b - a, 1 << 20))
                rows.append({"start": a, "end": b, "length": b - a, "source": src, "start_hex": hex(a),
                             "all_zero_sample": not any(sample), "sample_entropy": round(shannon_entropy(sample), 3)})
            r.add_table("unallocated_ranges", rows)
            total = sum(x["length"] for x in rows)
            r.summary = {"ranges": len(rows), "unallocated_bytes": total}
            r.add_finding("Unallocated space", f"{len(rows)} range(s), {total:,} bytes (approximation: may include FS metadata blocks)",
                          kind="observed", **r.summary)
            if ctx.opt("carve") and rows:
                types = [t for t in str(ctx.opt("types") or "").split(",") if t] or None
                res = carving.carve(ctx.target if img.kind == "raw" else None or ctx.target, ctx.out_dir("carved_unallocated"),
                                    types, [(x["start"], x["end"]) for x in rows if not x["all_zero_sample"] or x["length"] > (1 << 20)],
                                    cancelled=ctx.cancelled, progress=lambda p: ctx.progress(30 + p * 0.69, "carving")) \
                    if img.kind == "raw" else []
                if img.kind != "raw":
                    r.warnings.append("carving of unallocated space currently requires a raw image; convert E01 with ewfexport")
                for x in res:
                    r.artifacts.append({"path": x["file"], "description": f"carved from unallocated @ {x['offset_hex']}", "sha256": x["sha256"]})
                r.add_table("carved_files", res, ["offset_hex", "type", "size", "end_method", "sha256", "file"])
                r.summary["carved_files"] = len(res)
                if res:
                    r.add_finding("Files carved from unallocated space", f"{len(res)} file(s) recovered", "medium", "extracted")
        finally:
            img.close()
        ctx.progress(100, "done")
        return r


MODULES = [DiskLayout, DiskFilesystem, DiskUnallocated]
