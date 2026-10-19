"""Document forensics modules."""
from __future__ import annotations

import difflib
from pathlib import Path

from dft.core.hashing import hash_file
from dft.core.timeutil import parse_iso
from dft.modules.document_forensics.parsers import parse_document
from dft.modules.threat_intelligence.ioc import extract_iocs
from dft.plugins.base import Dependency, ForensicModule, Option


def _pdf_date(v: str):
    import datetime as dt
    import re
    m = re.match(r"D?:?(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?([Zz+\-])?(\d{2})?'?(\d{2})?", v or "")
    if not m:
        return None
    y, mo, d, h, mi, s, sign, oh, om = m.groups()
    base = dt.datetime(int(y), int(mo or 1), int(d or 1), int(h or 0), int(mi or 0), int(s or 0))
    if sign in ("Z", "z"):
        return parse_iso(base.isoformat() + "+00:00")
    if sign in ("+", "-"):
        off = dt.timedelta(hours=int(oh or 0), minutes=int(om or 0))
        st = parse_iso((base.replace(tzinfo=dt.timezone(off if sign == "+" else -off))).isoformat())
        st.original = v
        return st
    st = parse_iso(base.isoformat())
    st.original = v
    return st


class DocumentAnalyze(ForensicModule):
    name = "document.analyze"
    title = "Document forensics"
    category = "document"
    description = ("Metadata, embedded objects, hyperlinks, comments, tracked changes, hidden content and active-content indicators for "
                   "PDF, DOCX/XLSX/PPTX, ODT/ODS/ODP, RTF, legacy OLE (DOC/XLS/PPT) and text files. PDF structure analysis (pdfid-style).")
    input_types = ("document", "file")
    output_types = ("findings", "tables", "timeline", "iocs")
    dependencies = (Dependency("pypdf"), Dependency("olefile"))

    def run(self, ctx):
        r = self.new_result(ctx)
        p = ctx.target
        d = parse_document(p)
        hashes = hash_file(p, ("md5", "sha256"))
        r.summary = {"document_type": d["type"], "size": p.stat().st_size, **hashes}
        r.add_finding("Document identity", f"{d['type']} document", kind="observed", **hashes)
        text = d.pop("text", "") or ""
        meta_rows = []

        def meta(k, v, source):
            if v not in (None, "", [], {}):
                meta_rows.append({"source": source, "property": k, "value": str(v)[:2000]})

        t = d["type"]
        if t == "PDF":
            for k, v in (d.get("metadata") or {}).items():
                meta(k, v, "Info dictionary")
            for k, v in (d.get("xmp") or {}).items():
                meta(k, v, "XMP")
            raw = d["raw"]
            r.add_table("pdf_structure", [{"item": k, "value": v} for k, v in raw.items() if k not in ("keyword_counts", "uris", "info_dicts")] +
                        [{"item": f"count {k}", "value": v} for k, v in raw["keyword_counts"].items()], ["item", "value"])
            r.summary.update(pages=d.get("pages"), encrypted=d.get("encrypted"), revisions=raw["eof_markers"])
            kc = raw["keyword_counts"]
            if kc.get("/JS") or kc.get("/JavaScript"):
                sev = "high" if (kc.get("/OpenAction") or kc.get("/AA")) else "medium"
                r.add_finding("PDF contains JavaScript", f"/JS={kc.get('/JS')} /JavaScript={kc.get('/JavaScript')} OpenAction={kc.get('/OpenAction')} AA={kc.get('/AA')}",
                              sev, "interpretation")
            if kc.get("/Launch"):
                r.add_finding("PDF Launch action", "document can ask the viewer to launch an external program", "high", "interpretation")
            if kc.get("/EmbeddedFile") or d.get("embedded_files"):
                r.add_finding("Embedded files", f"{len(d.get('embedded_files', []))} attachment(s): " + ", ".join(e["name"] for e in d.get("embedded_files", [])),
                              "medium", "extracted", files=d.get("embedded_files", []))
            if raw["eof_markers"] > 1:
                r.add_finding("Incremental updates", f"{raw['eof_markers']} %%EOF markers: the file was modified after creation; earlier revisions "
                              "may be recoverable", "medium", "interpretation")
                if len(raw["info_dicts"]) > 1:
                    r.add_table("info_dictionary_revisions", [{"revision": i, "dictionary": x} for i, x in enumerate(raw["info_dicts"])])
            if raw.get("trailing_bytes_after_eof") and raw["trailing_bytes_after_eof"] > 16:
                r.add_finding("Data after final %%EOF", f"{raw['trailing_bytes_after_eof']} trailing bytes (polyglot/appended payload indicator)", "medium", "interpretation")
            if d.get("encrypted"):
                r.add_finding("Encrypted PDF", d.get("encryption_note", ""), "low", "observed")
            md = d.get("metadata") or {}
            xmp = d.get("xmp") or {}
            if md.get("Producer") and xmp.get("producer") and md["Producer"] != xmp["producer"]:
                r.add_finding("Info/XMP producer mismatch", f"Info: {md['Producer']} vs XMP: {xmp['producer']}", "low", "interpretation")
            for k, et in (("CreationDate", "document_created"), ("ModDate", "document_modified")):
                if md.get(k):
                    st = _pdf_date(md[k])
                    if st and st.utc:
                        r.add_event(st, "document", "PDF Info", et, f"{p.name}: {k}", str(p))
            if d.get("parse_error"):
                r.warnings.append(f"pypdf: {d['parse_error']}")
                r.add_finding("Malformed PDF structure", d["parse_error"], "low", "interpretation")
        elif t == "OOXML":
            for k, v in d["core"].items():
                meta(k, v, "core.xml")
            for k, v in d["app"].items():
                meta(k, v, "app.xml")
            for k, v in d["custom"].items():
                meta(k, v, "custom.xml")
            core = d["core"]
            if core.get("creator") and core.get("lastModifiedBy") and core["creator"] != core["lastModifiedBy"]:
                r.add_finding("Different author and last editor", f"creator {core['creator']}, last modified by {core['lastModifiedBy']}", "info", "extracted")
            for k, et in (("created", "document_created"), ("modified", "document_modified"), ("lastPrinted", "document_printed")):
                if core.get(k):
                    r.add_event(parse_iso(core[k]), "document", "OOXML core.xml", et, f"{p.name}: {k}", str(p))
            if d["has_macros"]:
                r.add_finding("VBA macros present", "vbaProject.bin found (macros are not executed by DFT)", "high", "observed")
            if d["external_relationships"]:
                tmpl = [x for x in d["external_relationships"] if x["type"] in ("attachedTemplate", "oleObject", "frame", "subDocument")]
                if tmpl:
                    r.add_finding("Remote template / external object", "; ".join(x["target"] for x in tmpl) +
                                  " (remote template injection indicator)", "high", "interpretation")
            if d["hidden_text"]:
                r.add_finding("Hidden text", f"{len(d['hidden_text'])} hidden run(s): " + " | ".join(d["hidden_text"])[:500], "medium", "extracted")
            if d["tracked_changes"]:
                r.add_finding("Tracked changes", f"{len(d['tracked_changes'])} revision mark(s) retained in the document", "low", "extracted")
            if d["hidden_sheets"]:
                r.add_finding("Hidden worksheets", ", ".join(f"{s['name']} ({s['state']})" for s in d["hidden_sheets"]), "medium", "extracted")
            if d["embedded"]:
                r.add_finding("Embedded objects", ", ".join(e["name"] for e in d["embedded"]), "medium", "extracted")
            r.add_table("external_relationships", d["external_relationships"])
            r.add_table("tracked_changes", d["tracked_changes"])
            r.add_table("embedded_objects", d["embedded"])
        elif t == "ODF":
            for k, v in d["meta"].items():
                meta(k, v, "meta.xml")
            for k, et in (("creation-date", "document_created"), ("date", "document_modified")):
                if d["meta"].get(k):
                    r.add_event(parse_iso(d["meta"][k]), "document", "ODF meta.xml", et, f"{p.name}: {k}", str(p))
            if d["has_macros"]:
                r.add_finding("Macros present", "Basic/ or Scripts/ storage found", "high", "observed")
            r.add_table("embedded_objects", d["embedded"])
        elif t == "RTF":
            for k, v in d["info"].items():
                meta(k, v, "RTF \\info")
            if d["objdata"]:
                r.add_finding("Embedded OLE objects in RTF", f"{d['objdata']} \\objdata block(s), classes: {', '.join(d['object_classes'][:10])}",
                              "high" if d["equation_editor"] else "medium", "interpretation")
            if d["has_template"]:
                r.add_finding("RTF template reference", "\\*\\template control word present (remote template indicator)", "medium", "interpretation")
        elif t == "OLE2":
            for k, v in d["metadata"].items():
                meta(k, v, "OLE property sets")
            r.add_table("ole_streams", [{"stream": s} for s in d["streams"]])
            if d["has_macros"]:
                r.add_finding("VBA macros present", "Macros/VBA storage present (not executed)", "high", "observed")
        elif t == "TEXT":
            meta("encoding", d["encoding"], "text analysis")
            meta("lines", d["lines"], "text analysis")
            if d["zero_width_chars"]:
                r.add_finding("Zero-width characters", f"{d['zero_width_chars']} zero-width characters (possible watermarking/steganography)", "low", "interpretation")
        r.add_table("metadata", meta_rows, ["source", "property", "value"])
        links = d.get("hyperlinks", [])
        r.add_table("hyperlinks", [{"url": u} for u in links])
        comments = d.get("comments", [])
        r.add_table("comments", comments)
        if comments:
            r.add_finding("Comments", f"{len(comments)} comment(s)", "info", "extracted")
        for k in ("author", "creator", "Author", "Creator", "lastModifiedBy", "initial-creator", "operator", "Producer", "Application", "Company"):
            for row in meta_rows:
                if row["property"] == k:
                    r.add_finding(f"{k}", row["value"], "info", "extracted", source=row["source"])
        blob = text + "\n" + "\n".join(links) + "\n" + "\n".join(x.get("target", "") for x in d.get("external_relationships", []))
        for i in extract_iocs(blob, limit=5000):
            r.add_ioc(i["type"], i["value"], f"in document {p.name}")
        r.add_table("text_preview", [{"text": text[:20000]}])
        return r


class DocumentCompare(ForensicModule):
    name = "document.compare"
    title = "Document comparison"
    category = "document"
    description = "Compares metadata and extracted text of two documents (any supported format) with a unified diff."
    input_types = ("document", "file")
    options = (Option("other", "path", "", "Second document (required)"),)

    def run(self, ctx):
        r = self.new_result(ctx)
        other = Path(str(ctx.opt("other") or ""))
        if not other.is_file():
            r.status = "error"
            r.errors.append("option 'other' must name an existing document")
            return r
        a, b = parse_document(ctx.target), parse_document(other)
        ta, tb = a.pop("text", "") or "", b.pop("text", "") or ""

        def flat(d, prefix=""):
            out = {}
            for k, v in d.items():
                if isinstance(v, dict):
                    out.update(flat(v, f"{prefix}{k}."))
                elif not isinstance(v, list):
                    out[prefix + k] = v
            return out
        fa, fb = flat(a), flat(b)
        diffs = [{"property": k, "a": str(fa.get(k, ""))[:300], "b": str(fb.get(k, ""))[:300]} for k in sorted(set(fa) | set(fb))
                 if str(fa.get(k)) != str(fb.get(k))]
        ud = list(difflib.unified_diff(ta.split(), tb.split(), "A", "B", lineterm="", n=3))[:5000]
        ratio = difflib.SequenceMatcher(None, ta[:200000], tb[:200000]).ratio() if ta or tb else 1.0
        r.add_table("metadata_differences", diffs)
        r.add_table("text_diff", [{"line": x} for x in ud])
        r.summary = {"type_a": a["type"], "type_b": b["type"], "text_similarity": round(ratio, 4), "metadata_differences": len(diffs)}
        r.add_finding("Document comparison", f"text similarity {ratio:.1%}, {len(diffs)} metadata differences", kind="observed", **r.summary)
        return r


MODULES = [DocumentAnalyze, DocumentCompare]
