"""Signature-based file carving with structure-aware end detection.

For each header hit the carver determines the file end by *parsing* the
format where possible (PNG chunks, ZIP end-of-central-directory, PE/ELF
headers, MP4 boxes, JPEG markers, PDF %%EOF) and falls back to footer or
maximum-size heuristics otherwise. Every carved file records the source
offset, method and hash so the result is reproducible.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path

from dft.core.safety import open_readonly

CHUNK = 8 * 1024 * 1024


@dataclass
class CarveType:
    name: str
    ext: str
    header: bytes
    header_offset: int = 0      # magic is located this many bytes after the file start
    max_size: int = 20 << 20
    footer: bytes | None = None


CARVE_TYPES = [
    CarveType("jpeg", "jpg", b"\xff\xd8\xff", 0, 30 << 20, b"\xff\xd9"),
    CarveType("png", "png", b"\x89PNG\r\n\x1a\n", 0, 50 << 20, b"IEND\xaeB`\x82"),
    CarveType("gif", "gif", b"GIF89a", 0, 20 << 20, b"\x00\x3b"),
    CarveType("gif87", "gif", b"GIF87a", 0, 20 << 20, b"\x00\x3b"),
    CarveType("pdf", "pdf", b"%PDF-", 0, 100 << 20, b"%%EOF"),
    CarveType("zip", "zip", b"PK\x03\x04", 0, 200 << 20, b"PK\x05\x06"),
    CarveType("pe", "exe", b"MZ", 0, 50 << 20),
    CarveType("elf", "elf", b"\x7fELF", 0, 100 << 20),
    CarveType("mp4", "mp4", b"ftyp", 4, 1 << 30),
    CarveType("sqlite", "sqlite", b"SQLite format 3\x00", 0, 500 << 20),
    CarveType("bmp", "bmp", b"BM", 0, 50 << 20),
]


def _read_at(fh, off, n):
    fh.seek(off)
    return fh.read(n)


def _end_png(fh, start, limit):
    off = start + 8
    while off < limit:
        hdr = _read_at(fh, off, 8)
        if len(hdr) < 8:
            return None
        ln, typ = struct.unpack(">I4s", hdr)
        if not typ.isalpha() or ln > limit:
            return None
        off += 12 + ln
        if typ == b"IEND":
            return off
    return None


def _scan_entropy(fh, off, limit):
    """Skip JPEG entropy-coded data; return offset of the next real marker."""
    while off < limit:
        buf = _read_at(fh, off, 1 << 16)
        if len(buf) < 2:
            return None
        i = buf.find(b"\xff")
        while i != -1 and i + 1 < len(buf):
            nxt = buf[i + 1]
            if nxt == 0x00 or 0xD0 <= nxt <= 0xD7 or nxt == 0xFF:
                i = buf.find(b"\xff", i + 1)
                continue
            return off + i
        off += len(buf) - 1
    return None


def _end_jpeg(fh, start, limit):
    off = start + 2
    while off < limit:
        m = _read_at(fh, off, 4)
        if len(m) < 2 or m[0] != 0xFF:
            return None
        marker = m[1]
        if marker == 0xFF:
            off += 1
            continue
        if marker == 0xD9:
            return off + 2
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            off += 2
            continue
        if len(m) < 4:
            return None
        seglen = struct.unpack(">H", m[2:4])[0]
        if seglen < 2:
            return None
        off += 2 + seglen
        if marker == 0xDA:
            off = _scan_entropy(fh, off, limit)
            if off is None:
                return None
    return None


def _end_zip(fh, start, limit):
    off = start
    pos = start
    while pos < limit:
        buf = _read_at(fh, pos, CHUNK)
        if not buf:
            return None
        i = buf.find(b"PK\x05\x06")
        if i != -1 and pos + i + 22 <= limit:
            eocd = _read_at(fh, pos + i, 22)
            if len(eocd) == 22:
                clen = struct.unpack("<H", eocd[20:22])[0]
                return pos + i + 22 + clen
        pos += max(len(buf) - 3, 1)
    return None


def _end_pe(fh, start, limit):
    h = _read_at(fh, start, 0x400)
    if len(h) < 0x40:
        return None
    pe = struct.unpack("<I", h[0x3C:0x40])[0]
    if pe > 0x1000:
        return None
    nt = _read_at(fh, start + pe, 24)
    if nt[:4] != b"PE\x00\x00":
        return None
    nsec, = struct.unpack("<H", nt[6:8])
    optsz, = struct.unpack("<H", nt[20:22])
    if not 0 < nsec < 96:
        return None
    sec = _read_at(fh, start + pe + 24 + optsz, 40 * nsec)
    end = 0
    for i in range(nsec):
        rsz, rptr = struct.unpack("<II", sec[i * 40 + 16:i * 40 + 24])
        end = max(end, rptr + rsz)
    return start + end if 0 < end <= limit - start else None


def _end_elf(fh, start, limit):
    h = _read_at(fh, start, 64)
    if len(h) < 52:
        return None
    is64 = h[4] == 2
    le = "<" if h[5] == 1 else ">"
    if is64:
        shoff, = struct.unpack(le + "Q", h[0x28:0x30])
        shentsize, shnum = struct.unpack(le + "HH", h[0x3A:0x3E])
    else:
        shoff, = struct.unpack(le + "I", h[0x20:0x24])
        shentsize, shnum = struct.unpack(le + "HH", h[0x2E:0x32])
    end = shoff + shentsize * shnum
    return start + end if 0 < end <= limit - start else None


def _end_mp4(fh, start, limit):
    off = start
    seen = 0
    while off < limit:
        h = _read_at(fh, off, 16)
        if len(h) < 8:
            break
        size, typ = struct.unpack(">I4s", h[:8])
        if size == 1 and len(h) >= 16:
            size = struct.unpack(">Q", h[8:16])[0]
        if size < 8 or not all(32 <= c < 127 for c in typ):
            break
        off += size
        seen += 1
    return off if seen >= 2 and off <= limit else None


def _end_sqlite(fh, start, limit):
    h = _read_at(fh, start, 100)
    if len(h) < 100:
        return None
    ps = struct.unpack(">H", h[16:18])[0]
    ps = 65536 if ps == 1 else ps
    pages = struct.unpack(">I", h[28:32])[0]
    end = ps * pages
    return start + end if 0 < end <= limit - start else None


def _end_bmp(fh, start, limit):
    h = _read_at(fh, start, 30)
    if len(h) < 30:
        return None
    size = struct.unpack("<I", h[2:6])[0]
    off_bits = struct.unpack("<I", h[10:14])[0]
    dib = struct.unpack("<I", h[14:18])[0]
    if dib not in (12, 40, 52, 56, 108, 124) or off_bits > size or size < 54:
        return None
    return start + size if size <= limit - start else None


def _end_footer(fh, start, limit, footer, last=False):
    pos = start
    found = None
    while pos < limit:
        buf = _read_at(fh, pos, min(CHUNK, limit - pos))
        if not buf:
            break
        i = buf.rfind(footer) if last else buf.find(footer)
        if i != -1:
            found = pos + i + len(footer)
            if not last:
                return found
        pos += max(len(buf) - len(footer), 1)
    return found


_PARSERS = {"png": _end_png, "jpeg": _end_jpeg, "zip": _end_zip, "pe": _end_pe, "elf": _end_elf, "mp4": _end_mp4,
            "sqlite": _end_sqlite, "bmp": _end_bmp}


def _validate(ct: CarveType, head: bytes) -> bool:
    if ct.name == "pe":
        if len(head) < 0x40:
            return False
        pe = struct.unpack("<I", head[0x3C:0x40])[0]
        return pe < len(head) - 4 and head[pe:pe + 4] == b"PE\x00\x00"
    if ct.name == "elf":
        return len(head) > 6 and head[4] in (1, 2) and head[5] in (1, 2)
    if ct.name == "mp4":
        return head[8:12].isalnum() if len(head) >= 12 else False
    if ct.name == "jpeg":
        return len(head) > 3 and head[3] in (0xE0, 0xE1, 0xE2, 0xDB, 0xEE, 0xC0, 0xC4, 0xFE, 0xED)
    if ct.name == "bmp":
        return len(head) >= 18 and struct.unpack("<I", head[14:18])[0] in (12, 40, 52, 56, 108, 124)
    return True


def find_headers(path: Path, types: list[CarveType], start: int = 0, end: int | None = None, cancelled=None,
                 progress=None, ranges: list[tuple[int, int]] | None = None):
    """Yield (offset, CarveType) for each header occurrence (file-start offset)."""
    size = path.stat().st_size if end is None else end
    maxlen = max(len(t.header) + t.header_offset for t in types)
    scan_ranges = ranges or [(start, size)]
    total = sum(b - a for a, b in scan_ranges) or 1
    done = 0
    with open_readonly(path) as fh:
        for rs, re_ in scan_ranges:
            pos = rs
            while pos < re_:
                if cancelled and cancelled():
                    return
                fh.seek(pos)
                buf = fh.read(min(CHUNK + maxlen, re_ - pos + maxlen))
                if not buf:
                    break
                hits = []
                for t in types:
                    i = buf.find(t.header)
                    while i != -1:
                        fstart = pos + i - t.header_offset
                        if i < CHUNK and fstart >= rs:
                            hits.append((fstart, t))
                        i = buf.find(t.header, i + 1)
                for h in sorted(hits, key=lambda x: x[0]):
                    yield h
                step = min(CHUNK, re_ - pos)
                pos += step
                done += step
                if progress:
                    progress(int(done * 100 / total))


def carve(path: str | Path, out_dir: str | Path, types: list[str] | None = None, ranges: list[tuple[int, int]] | None = None,
          max_files: int = 10000, min_size: int = 64, cancelled=None, progress=None) -> list[dict]:
    path = Path(path)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    sel = [t for t in CARVE_TYPES if types is None or t.name in types or t.ext in types]
    size = path.stat().st_size
    results = []
    covered_until = -1
    with open_readonly(path) as fh:
        for off, ct in find_headers(path, sel, cancelled=cancelled, progress=progress, ranges=ranges):
            if len(results) >= max_files:
                break
            if off < covered_until and ct.name in ("jpeg", "pe", "bmp"):
                continue  # embedded thumbnail / resource inside an already carved file
            head = _read_at(fh, off, 0x400)
            if not _validate(ct, head):
                continue
            limit = min(size, off + ct.max_size)
            method = "structure"
            end = _PARSERS[ct.name](fh, off, limit) if ct.name in _PARSERS else None
            if end is None and ct.footer:
                method = "footer"
                end = _end_footer(fh, off + len(ct.header), limit, ct.footer, last=(ct.name == "pdf"))
            if end is None:
                if ct.name in ("pe", "elf", "sqlite", "bmp", "mp4"):
                    continue
                method = "max-size (truncated/fragmented?)"
                end = limit
            length = end - off
            if length < min_size:
                continue
            fh.seek(off)
            data_hash = hashlib.sha256()
            name = f"carved_{off:012x}.{ct.ext}"
            remaining = length
            with open(out_dir / name, "wb") as out:
                while remaining > 0:
                    b = fh.read(min(CHUNK, remaining))
                    if not b:
                        break
                    out.write(b)
                    data_hash.update(b)
                    remaining -= len(b)
            results.append({"offset": off, "offset_hex": f"0x{off:x}", "type": ct.name, "size": length,
                            "end_method": method, "file": str(out_dir / name), "sha256": data_hash.hexdigest()})
            covered_until = max(covered_until, end)
    return results
