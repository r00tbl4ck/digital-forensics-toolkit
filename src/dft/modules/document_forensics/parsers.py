"""Document metadata/structure parsers. All read-only; macros and scripts are never executed."""
from __future__ import annotations

import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from dft.core.safety import open_readonly

MAX_XML = 50 * 1024 * 1024
PDF_KEYWORDS = ["/JS", "/JavaScript", "/AA", "/OpenAction", "/Launch", "/EmbeddedFile", "/RichMedia", "/XFA", "/AcroForm",
                "/URI", "/SubmitForm", "/GoToR", "/GoToE", "/ObjStm", "/Encrypt", "/JBIG2Decode", "/Colors > 2^24"]


def _xml(zf: zipfile.ZipFile, name: str):
    info = zf.getinfo(name)
    if info.file_size > MAX_XML:
        raise ValueError(f"{name} too large")
    data = zf.read(name)
    if b"<!ENTITY" in data[:4096]:
        raise ValueError(f"{name} declares XML entities (refused: XXE/billion-laughs protection)")
    return ET.fromstring(data)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def pdf_raw_scan(data: bytes) -> dict:
    counts = {}
    for k in PDF_KEYWORDS:
        if k.startswith("/Colors"):
            continue
        counts[k] = len(re.findall(re.escape(k.encode()) + rb"(?![A-Za-z])", data))
    return {
        "header": data[:8].decode("latin-1", "replace").strip(),
        "eof_markers": data.count(b"%%EOF"),
        "xref_sections": len(re.findall(rb"(?<![A-Za-z])xref\s", data)) + len(re.findall(rb"/Type\s*/XRef", data)),
        "objects": len(re.findall(rb"\d+\s+\d+\s+obj\b", data)),
        "streams": data.count(b"stream\r") + data.count(b"stream\n"),
        "keyword_counts": counts,
        "trailing_bytes_after_eof": len(data) - (data.rfind(b"%%EOF") + 5) if b"%%EOF" in data else None,
        "uris": sorted(set(m.decode("latin-1") for m in re.findall(rb"/URI\s*\(([^)]{1,2000})\)", data)))[:500],
        "info_dicts": [m.decode("latin-1", "replace")[:1000] for m in re.findall(rb"<<[^<>]*?/(?:Author|Producer|Creator)[^<>]*?>>", data)][:20],
    }


def parse_pdf(path: Path) -> dict:
    with open_readonly(path) as fh:
        data = fh.read()
    res = {"type": "PDF", "raw": pdf_raw_scan(data)}
    try:
        from pypdf import PdfReader
        rd = PdfReader(path, strict=False)
        res["encrypted"] = rd.is_encrypted
        if rd.is_encrypted:
            try:
                rd.decrypt("")
                res["encryption_note"] = "encrypted with empty user password (opened)"
            except Exception:
                res["encryption_note"] = "encrypted - content not accessible without the password"
        meta = rd.metadata or {}
        res["metadata"] = {str(k).lstrip("/"): str(v) for k, v in meta.items()}
        res["pages"] = len(rd.pages)
        try:
            xmp = rd.xmp_metadata
            if xmp is not None:
                res["xmp"] = {"creator_tool": xmp.xmp_creator_tool, "create_date": str(xmp.xmp_create_date),
                              "modify_date": str(xmp.xmp_modify_date), "producer": xmp.pdf_producer,
                              "document_id": xmp.xmpmm_document_id, "instance_id": xmp.xmpmm_instance_id}
        except Exception as exc:
            res["xmp_error"] = str(exc)
        try:
            res["embedded_files"] = [{"name": n, "size": sum(len(x) for x in v) if isinstance(v, list) else len(v)}
                                     for n, v in (rd.attachments or {}).items()]
        except Exception as exc:
            res["embedded_files"] = []
            res["attachments_error"] = str(exc)
        links = set(res["raw"]["uris"])
        text = []
        for i, pg in enumerate(rd.pages[:200]):
            try:
                for a in pg.get("/Annots", []) or []:
                    ao = a.get_object()
                    act = ao.get("/A")
                    if act is not None:
                        act = act.get_object()
                        if act.get("/URI"):
                            links.add(str(act["/URI"]))
                text.append(pg.extract_text() or "")
            except Exception:
                continue
        res["hyperlinks"] = sorted(links)
        res["text"] = "\n".join(text)[:2_000_000]
        try:
            root = rd.trailer["/Root"]
            res["catalog_keys"] = [str(k) for k in root.keys()]
            res["has_open_action"] = "/OpenAction" in root
            res["has_acroform"] = "/AcroForm" in root
        except Exception:
            pass
    except Exception as exc:
        res["parse_error"] = f"{type(exc).__name__}: {exc}"
    return res


def parse_ooxml(path: Path) -> dict:
    res = {"type": "OOXML", "core": {}, "app": {}, "custom": {}, "comments": [], "hyperlinks": [], "external_relationships": [],
           "embedded": [], "has_macros": False, "hidden_text": [], "tracked_changes": [], "hidden_sheets": [], "text": ""}
    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
        res["parts"] = len(names)
        if "docProps/core.xml" in names:
            for el in _xml(zf, "docProps/core.xml"):
                res["core"][_local(el.tag)] = (el.text or "").strip()
        if "docProps/app.xml" in names:
            for el in _xml(zf, "docProps/app.xml"):
                if el.text and el.text.strip():
                    res["app"][_local(el.tag)] = el.text.strip()
        if "docProps/custom.xml" in names:
            for prop in _xml(zf, "docProps/custom.xml"):
                val = next((c.text for c in prop), "")
                res["custom"][prop.get("name", "?")] = val
        res["has_macros"] = any(n.lower().endswith("vbaproject.bin") for n in names)
        res["embedded"] = [{"name": n, "size": zf.getinfo(n).file_size} for n in names
                           if "/embeddings/" in n or n.lower().endswith((".bin", ".ole")) and "vbaProject" not in n]
        for n in names:
            if n.endswith(".rels"):
                for rel in _xml(zf, n):
                    tgt, mode, rtype = rel.get("Target", ""), rel.get("TargetMode", ""), rel.get("Type", "").rsplit("/", 1)[-1]
                    if mode == "External":
                        res["external_relationships"].append({"part": n, "type": rtype, "target": tgt})
                        if rtype == "hyperlink":
                            res["hyperlinks"].append(tgt)
            elif re.search(r"(word|ppt|xl)/comments\d*\.xml$", n) or n.startswith("ppt/comments/"):
                root = _xml(zf, n)
                for c in root.iter():
                    if _local(c.tag) == "comment":
                        txt = "".join(t.text or "" for t in c.iter() if _local(t.tag) in ("t", "text"))
                        res["comments"].append({"author": c.get(f"{{{_ns(c)}}}author") or c.get("authorId") or "",
                                                "date": c.get(f"{{{_ns(c)}}}date", ""), "text": txt[:2000]})
        if "word/document.xml" in names:
            root = _xml(zf, "word/document.xml")
            texts = []
            for p in root.iter():
                tag = _local(p.tag)
                if tag == "r":
                    vanish = any(_local(x.tag) == "vanish" for x in p.iter())
                    t = "".join(x.text or "" for x in p.iter() if _local(x.tag) == "t")
                    if vanish and t:
                        res["hidden_text"].append(t)
                    texts.append(t)
                elif tag in ("ins", "del"):
                    ns = _ns(p)
                    t = "".join(x.text or "" for x in p.iter() if _local(x.tag) in ("t", "delText"))
                    res["tracked_changes"].append({"type": "insertion" if tag == "ins" else "deletion", "author": p.get(f"{{{ns}}}author", ""),
                                                   "date": p.get(f"{{{ns}}}date", ""), "text": t[:1000]})
            res["text"] = " ".join(texts)
        if "xl/workbook.xml" in names:
            root = _xml(zf, "xl/workbook.xml")
            for s in root.iter():
                if _local(s.tag) == "sheet" and s.get("state") in ("hidden", "veryHidden"):
                    res["hidden_sheets"].append({"name": s.get("name"), "state": s.get("state")})
            if "xl/sharedStrings.xml" in names:
                res["text"] = " ".join(t.text or "" for t in _xml(zf, "xl/sharedStrings.xml").iter() if _local(t.tag) == "t")[:2_000_000]
        slides = [n for n in names if re.match(r"ppt/slides/slide\d+\.xml$", n)]
        if slides:
            res["slides"] = len(slides)
            res["text"] = " ".join(t.text or "" for n in slides for t in _xml(zf, n).iter() if _local(t.tag) == "t")[:2_000_000]
    return res


def _ns(el) -> str:
    return el.tag[1:].split("}")[0] if el.tag.startswith("{") else ""


def parse_odf(path: Path) -> dict:
    res = {"type": "ODF", "meta": {}, "hyperlinks": [], "comments": [], "embedded": [], "has_macros": False, "text": ""}
    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
        res["mimetype"] = zf.read("mimetype").decode(errors="replace") if "mimetype" in names else ""
        if "meta.xml" in names:
            for el in _xml(zf, "meta.xml").iter():
                t = _local(el.tag)
                if el.text and el.text.strip() and t not in ("document-meta", "meta"):
                    res["meta"][t] = el.text.strip()
                if t == "document-statistic":
                    res["meta"].update({_local(k): v for k, v in el.attrib.items()})
        res["has_macros"] = any(n.startswith(("Basic/", "Scripts/")) for n in names)
        res["embedded"] = [{"name": n, "size": zf.getinfo(n).file_size} for n in names if n.startswith("Object") or n.startswith("Pictures/")]
        if "content.xml" in names:
            root = _xml(zf, "content.xml")
            for el in root.iter():
                t = _local(el.tag)
                if t == "a":
                    for k, v in el.attrib.items():
                        if _local(k) == "href":
                            res["hyperlinks"].append(v)
                elif t == "annotation":
                    res["comments"].append({"text": " ".join(x.text or "" for x in el.iter() if x.text)[:2000]})
            res["text"] = " ".join(x.text or "" for x in root.iter() if x.text)[:2_000_000]
    return res


def parse_rtf(path: Path) -> dict:
    with open_readonly(path) as fh:
        data = fh.read(64 << 20).decode("latin-1", "replace")
    info = {}
    m = re.search(r"\{\\info(.*?)\}\s*(?:\{\\|\\)", data, re.S)
    block = m.group(1) if m else data[:20000]
    for k in ("title", "subject", "author", "operator", "company", "keywords", "comment", "doccomm", "manager"):
        mm = re.search(r"\{\\" + k + r"\s+([^}]*)\}", block)
        if mm:
            info[k] = mm.group(1).strip()
    for k in ("creatim", "revtim", "printim", "buptim"):
        mm = re.search(r"\{\\" + k + r"((?:\\[a-z]+\d+)+)\}", block)
        if mm:
            parts = dict(re.findall(r"\\([a-z]+)(\d+)", mm.group(1)))
            try:
                info[k] = f"{int(parts['yr']):04d}-{int(parts.get('mo', 1)):02d}-{int(parts.get('dy', 1)):02d}T{int(parts.get('hr', 0)):02d}:{int(parts.get('min', 0)):02d}:{int(parts.get('sec', 0)):02d}"
            except KeyError:
                pass
    objs = re.findall(r"\\objclass\s+([^}\\]+)", data)
    return {"type": "RTF", "info": info, "objects": len(re.findall(r"\\object\b", data)), "objdata": len(re.findall(r"\\objdata", data)),
            "object_classes": objs[:50], "hyperlinks": sorted(set(re.findall(r'HYPERLINK\s+"([^"]+)"', data)))[:500],
            "has_template": bool(re.search(r"\\\*\\template", data)), "text": re.sub(r"\\[a-z]+-?\d* ?|[{}]", "", data)[:1_000_000],
            "equation_editor": "Equation.3" in data}


def parse_ole(path: Path) -> dict:
    import olefile
    res = {"type": "OLE2", "streams": [], "has_macros": False, "metadata": {}}
    with olefile.OleFileIO(str(path)) as ole:
        res["streams"] = ["/".join(s) for s in ole.listdir()][:2000]
        res["has_macros"] = any(s[0].lower() in ("macros", "_vba_project_cur", "vba") or "vba" in [x.lower() for x in s] for s in ole.listdir())
        m = ole.get_metadata()
        for attr in m.SUMMARY_ATTRIBS + m.DOCSUM_ATTRIBS:
            v = getattr(m, attr, None)
            if v not in (None, b"", ""):
                res["metadata"][attr] = v.decode("latin-1", "replace") if isinstance(v, bytes) else str(v)
    return res


def parse_text(path: Path) -> dict:
    with open_readonly(path) as fh:
        raw = fh.read(64 << 20)
    enc = "utf-8"
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        enc = "utf-16"
    elif raw[:3] == b"\xef\xbb\xbf":
        enc = "utf-8-sig"
    try:
        text = raw.decode(enc)
    except UnicodeDecodeError:
        enc = "latin-1"
        text = raw.decode(enc)
    zw = len(re.findall("[\u200b\u200c\u200d\u2060\ufeff]", text))
    return {"type": "TEXT", "encoding": enc, "lines": text.count("\n") + 1, "characters": len(text), "zero_width_chars": zw,
            "trailing_whitespace_lines": sum(1 for line in text.splitlines() if line != line.rstrip()), "text": text[:2_000_000]}


def parse_document(path: Path) -> dict:
    with open_readonly(path) as fh:
        head = fh.read(8)
    if head.startswith(b"%PDF"):
        return parse_pdf(path)
    if head.startswith(b"PK"):
        with zipfile.ZipFile(path) as zf:
            n = set(zf.namelist())
        if "[Content_Types].xml" in n:
            return parse_ooxml(path)
        if "mimetype" in n or "content.xml" in n:
            return parse_odf(path)
        raise ValueError("ZIP archive is not an OOXML or ODF document")
    if head.startswith(b"{\\rtf"):
        return parse_rtf(path)
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        return parse_ole(path)
    return parse_text(path)
