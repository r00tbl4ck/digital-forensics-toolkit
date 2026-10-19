"""File type identification, extension mismatch and entropy."""
from __future__ import annotations

import math
import zipfile
from collections import Counter
from pathlib import Path

from dft.core.safety import open_readonly
from dft.modules.file_forensics.signatures import identify_bytes, looks_like_text, refine_zip

HEAD = 0x8010  # enough for ISO9660 signature at 0x8001


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    try:
        from dft.native import accel
        if accel.available():
            return accel.entropy(data)
    except Exception:
        pass
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def file_entropy(path: str | Path, sample_limit: int = 64 * 1024 * 1024) -> float:
    try:
        from dft.native import accel
        if accel.available():
            counts, total = accel.histogram(str(path), sample_limit)
            return -sum((c / total) * math.log2(c / total) for c in counts if c) if total else 0.0
    except Exception:
        pass
    counts = [0] * 256
    total = 0
    with open_readonly(path) as fh:
        while total < sample_limit:
            buf = fh.read(1 << 20)
            if not buf:
                break
            for b, c in Counter(buf).items():
                counts[b] += c
            total += len(buf)
    if not total:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


def block_entropy(path: str | Path, block: int = 4096, max_blocks: int = 4096) -> list[float]:
    p = Path(path)
    size = p.stat().st_size
    if size == 0:
        return []
    step = max(block, (size // max_blocks) // block * block or block)
    try:
        from dft.native import accel
        if accel.available():
            return accel.block_entropy(str(p), block, step, max_blocks)
    except Exception:
        pass
    out = []
    with open_readonly(p) as fh:
        off = 0
        while off < size and len(out) < max_blocks:
            fh.seek(off)
            out.append(shannon_entropy(fh.read(block)))
            off += step
    return out


def identify_file(path: str | Path) -> dict:
    """Identify a file by content. Returns a dict with type, mime, category and mismatch flag."""
    p = Path(path)
    with open_readonly(p) as fh:
        head = fh.read(HEAD)
    matches = identify_bytes(head)
    ext = p.suffix.lower().lstrip(".")
    info = {"path": str(p), "extension": ext, "size": p.stat().st_size}
    if matches:
        sig = matches[0]
        info.update(type=sig.name, mime=sig.mime, category=sig.category, expected_extensions=list(sig.extensions))
        if sig.name.startswith("ZIP"):
            try:
                with zipfile.ZipFile(p) as zf:
                    sub = refine_zip(p, zf.namelist())
                if sub:
                    info["subtype"] = sub
                    info["category"] = "document" if sub in ("docx", "xlsx", "pptx", "odf", "ooxml") else "archive"
            except (zipfile.BadZipFile, OSError):
                info["subtype"] = "corrupt_zip"
        if sig.name == "Windows PE executable" and len(head) > 0x40:
            pe_off = int.from_bytes(head[0x3C:0x40], "little")
            info["pe_header_valid"] = pe_off + 4 <= len(head) and head[pe_off:pe_off + 4] == b"PE\x00\x00"
    elif looks_like_text(head):
        info.update(type="Text", mime="text/plain", category="text", expected_extensions=[])
    else:
        info.update(type="Unknown binary", mime="application/octet-stream", category="unknown", expected_extensions=[])
    info["extension_mismatch"] = _mismatch(ext, info)
    info["magic_hex"] = head[:16].hex(" ")
    try:
        import magic  # optional libmagic cross-check
        info["libmagic"] = magic.from_buffer(head[:8192])
    except Exception:
        pass
    return info


_TEXT_EXT = {"txt", "log", "csv", "json", "xml", "html", "htm", "md", "py", "js", "c", "h", "cpp", "ini", "cfg", "conf",
             "yml", "yaml", "sh", "ps1", "bat", "cmd", "vbs", "sql", "css", "rtf", "svg", "eml", "tsv", "toml", "rst", ""}


def _mismatch(ext: str, info: dict) -> bool:
    exp = info.get("expected_extensions") or []
    cat = info.get("category")
    if cat == "unknown":
        return False
    if cat == "text":
        return ext not in _TEXT_EXT and ext in _KNOWN_BINARY_EXT
    if not exp or "" in exp:
        return False
    sub = info.get("subtype")
    if sub and sub in ("docx", "xlsx", "pptx", "apk", "jar"):
        return ext != sub and ext not in ("zip",) and not (sub == "jar" and ext in ("war", "ear"))
    return ext not in exp


_KNOWN_BINARY_EXT = {"jpg", "jpeg", "png", "gif", "pdf", "zip", "docx", "xlsx", "pptx", "exe", "dll", "mp4", "mp3",
                     "doc", "xls", "ppt", "7z", "rar", "gz", "sqlite", "db", "bmp", "tif", "tiff", "avi", "mov"}
