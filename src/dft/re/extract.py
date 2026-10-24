"""Recursive extraction of payloads embedded in a sample.

Finds executables embedded at any offset (plain or single-byte-XOR encoded),
PE resources, overlays and ZIP archives, writes each payload to the analysis
work directory (read-only) and repeats on every payload up to ``max_depth``.

Password-protected archives are listed but not opened unless the analyst
supplies the password; nothing is brute-forced.
"""
from __future__ import annotations

import hashlib
import io
import struct
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

from dft.core.safety import make_readonly, open_readonly

DOS_STUB = b"This program cannot be run in DOS mode"
MAX_PAYLOAD = 256 << 20


@dataclass
class Payload:
    id: int
    parent: int | None
    depth: int
    kind: str                 # embedded_pe / xor_pe / resource / overlay / zip_member / zip_archive / root
    offset: int
    size: int
    type: str
    sha256: str
    md5: str
    path: str = ""
    note: str = ""
    children: list[int] = field(default_factory=list)

    def row(self) -> dict:
        d = asdict(self)
        d.pop("children")
        d["offset"] = f"0x{self.offset:x}"
        return d


def _pe_extent(data: bytes, off: int) -> int | None:
    """Size of a PE image starting at ``off`` (headers + raw section data + certificate), or None if not a PE."""
    if data[off:off + 2] != b"MZ" or off + 0x40 > len(data):
        return None
    e_lfanew = struct.unpack_from("<I", data, off + 0x3C)[0]
    if not 0x40 <= e_lfanew <= 0x1000 or off + e_lfanew + 0x18 > len(data):
        return None
    if data[off + e_lfanew:off + e_lfanew + 4] != b"PE\x00\x00":
        return None
    try:
        nsec, = struct.unpack_from("<H", data, off + e_lfanew + 6)
        opt_size, = struct.unpack_from("<H", data, off + e_lfanew + 20)
        opt = off + e_lfanew + 24
        magic, = struct.unpack_from("<H", data, opt)
        size_hdrs, = struct.unpack_from("<I", data, opt + 60)
        end = size_hdrs
        sec = opt + opt_size
        for i in range(min(nsec, 96)):
            raw_size, raw_ptr = struct.unpack_from("<II", data, sec + i * 40 + 16)
            if raw_ptr and raw_size:
                end = max(end, raw_ptr + raw_size)
        dd = opt + (96 if magic == 0x10B else 112)
        cert_off, cert_size = struct.unpack_from("<II", data, dd + 4 * 8)
        if cert_off and cert_size and cert_off + cert_size <= len(data) - off + 0x1000000:
            end = max(end, cert_off + cert_size)
    except struct.error:
        return None
    return min(end, len(data) - off) if end > 0x40 else None


def _type(data: bytes) -> str:
    try:
        from dft.modules.file_forensics.signatures import identify_bytes, looks_like_text
        m = identify_bytes(data[:0x8010])
        if m:
            return m[0].name
        return "Text" if looks_like_text(data[:4096]) else "Unknown binary"
    except Exception:
        return "unknown"


def _xor_find(data: bytes, max_hits: int = 20) -> list[tuple[int, int]]:
    """(offset_of_MZ, key) for executables encoded with a single-byte XOR key (key != 0)."""
    hits = []
    for key in range(1, 256):
        needle = bytes(c ^ key for c in DOS_STUB)
        start = 0
        while (i := data.find(needle, start)) != -1 and len(hits) < max_hits:
            start = i + 1
            mzk = bytes((ord("M") ^ key, ord("Z") ^ key))
            for mz in range(max(0, i - 0x100), max(0, i - 0x3F)):
                if data[mz:mz + 2] == mzk:
                    hits.append((mz, key))
                    break
    return hits


class Extractor:
    def __init__(self, out_dir: str | Path, max_depth: int = 6, max_payloads: int = 200, zip_passwords: list[str] | None = None,
                 min_resource: int = 2048, xor_scan: bool = True, cancelled=None):
        self.out = Path(out_dir)
        self.out.mkdir(parents=True, exist_ok=True)
        self.max_depth = max_depth
        self.max_payloads = max_payloads
        self.passwords = [p.encode() for p in (zip_passwords or []) if p]
        self.min_resource = min_resource
        self.xor_scan = xor_scan
        self.cancelled = cancelled
        self.payloads: list[Payload] = []
        self.warnings: list[str] = []
        self._seen: set[str] = set()

    def run(self, path: str | Path) -> list[Payload]:
        with open_readonly(path) as fh:
            data = fh.read(MAX_PAYLOAD + 1)
        if len(data) > MAX_PAYLOAD:
            self.warnings.append(f"sample larger than {MAX_PAYLOAD >> 20} MiB; only the first part is scanned")
            data = data[:MAX_PAYLOAD]
        root = self._add(None, 0, "root", 0, data, note=Path(path).name, write=False)
        self.zero_tail = len(data) - len(data.rstrip(b"\x00"))
        root.path = str(path)
        self._scan(root, data)
        return self.payloads

    # ------------------------------------------------------------------
    def _add(self, parent: Payload | None, depth: int, kind: str, offset: int, data: bytes, note: str = "", write: bool = True,
             typ: str | None = None) -> Payload:
        sha = hashlib.sha256(data).hexdigest()
        p = Payload(len(self.payloads), parent.id if parent else None, depth, kind, offset, len(data), typ or _type(data), sha,
                    hashlib.md5(data).hexdigest(), note=note)
        if write and data:
            ext = {"Windows PE executable": "bin", "ZIP archive / OOXML / ODF": "zip"}.get(p.type, "bin")
            f = self.out / f"payload_{p.id:03d}_{sha[:12]}.{ext}"
            if not f.exists():
                f.write_bytes(data)
                make_readonly(f)
            p.path = str(f)
        self.payloads.append(p)
        if parent:
            parent.children.append(p.id)
        return p

    def _child(self, parent: Payload, kind: str, offset: int, data: bytes, note: str = "", typ: str | None = None):
        if len(self.payloads) >= self.max_payloads:
            if "payload limit" not in " ".join(self.warnings):
                self.warnings.append(f"payload limit ({self.max_payloads}) reached")
            return None
        sha = hashlib.sha256(data).hexdigest()
        if sha in self._seen or sha == self.payloads[0].sha256:
            return None
        self._seen.add(sha)
        p = self._add(parent, parent.depth + 1, kind, offset, data, note, typ=typ)
        if p.depth < self.max_depth and not (self.cancelled and self.cancelled()):
            self._scan(p, data)
        return p

    def _scan(self, node: Payload, data: bytes) -> None:
        covered: list[tuple[int, int]] = []
        own = _pe_extent(data, 0)
        if own:
            covered.extend(self._pe_internals(node, data[:own], data))
            if own < len(data) and len(data) - own >= 512:
                ov = data[own:]
                if any(ov[:4096]):
                    self._child(node, "overlay", own, ov, "data appended after the PE image")
        # candidate embedded executables (ranges only; extracted after archives are resolved)
        pe_ranges: list[tuple[int, int]] = []
        start = 1
        while (i := data.find(b"MZ", start)) != -1:
            start = i + 1
            if any(a <= i < b for a, b in covered + pe_ranges):
                continue
            n = _pe_extent(data, i)
            if n:
                pe_ranges.append((i, i + n))
        # embedded ZIP archives (also covers OOXML/JAR/APK); archives inside an embedded executable belong to it
        start = 0
        listed_incomplete = False
        while (i := data.find(b"PK\x03\x04", start)) != -1:
            start = i + 4
            if any(a <= i < b for a, b in covered + pe_ranges) or not self._plausible_local_header(data, i):
                continue
            end = self._zip_end(data, i)
            if not end:
                if not listed_incomplete:
                    listed_incomplete = True
                    n = self._zip_local_list(node, data, i)
                    covered.append((i, i + max(n, 4)))
                continue
            covered.append((i, end))
            blob = data[i:end]
            if i == 0 and end == len(data) and node.kind != "root":
                self._zip_members(node, blob)
            else:
                z = self._child(node, "zip_archive", i, blob, f"ZIP archive at offset 0x{i:x}", typ="ZIP archive")
                if z:
                    self._zip_members(z, blob)
            start = end
        # embedded executables at any offset (those inside an archive were extracted as archive members)
        for a0, b0 in pe_ranges:
            if any(a <= a0 < b for a, b in covered):
                continue
            covered.append((a0, b0))
            self._child(node, "embedded_pe", a0, data[a0:b0], f"PE image embedded at offset 0x{a0:x}")
        if self.xor_scan and len(data) <= 64 << 20:
            for off, key in _xor_find(data):
                if any(a <= off < b for a, b in covered):
                    continue
                dec = bytes(c ^ key for c in data[off:off + 0x2000])
                n = _pe_extent(dec, 0)
                if n:
                    full = bytes(c ^ key for c in data[off:off + n])
                    n = _pe_extent(full, 0) or n
                    covered.append((off, off + n))
                    self._child(node, "xor_pe", off, full[:n], f"PE image XOR-encoded with key 0x{key:02x} at offset 0x{off:x}")

    @staticmethod
    def _zip_end(data: bytes, start: int) -> int | None:
        j = data.find(b"PK\x05\x06", start)
        while j != -1:
            if j + 22 <= len(data):
                cd_size, cd_off = struct.unpack_from("<II", data, j + 12)
                clen, = struct.unpack_from("<H", data, j + 20)
                if start + cd_off + cd_size == j:
                    return min(len(data), j + 22 + clen)
            j = data.find(b"PK\x05\x06", j + 4)
        return None
    @staticmethod
    def _plausible_local_header(data: bytes, i: int) -> bool:
        if i + 30 > len(data):
            return False
        ver, flags, method = struct.unpack_from("<HHH", data, i + 4)
        nlen, = struct.unpack_from("<H", data, i + 26)
        if ver > 63 or method not in (0, 1, 6, 8, 9, 12, 14, 93, 95, 98, 99) or not 0 < nlen <= 512:
            return False
        name = data[i + 30:i + 30 + nlen]
        return len(name) == nlen and all(0x20 <= c < 0x7F or c >= 0x80 for c in name)

    def _zip_local_list(self, node: Payload, data: bytes, start: int) -> int:
        """Archive without a central directory (truncated/damaged): list members from local file headers."""
        names, enc, pos = [], 0, start
        while len(names) < 500 and data[pos:pos + 4] == b"PK\x03\x04" and pos + 30 <= len(data):
            flags, method, _t, _d, _crc, csize, usize, nlen, xlen = struct.unpack_from("<HHHHIIIHH", data, pos + 6)
            name = data[pos + 30:pos + 30 + nlen].decode("cp437", "replace")
            names.append((name, csize, usize, bool(flags & 1)))
            enc += flags & 1
            if flags & 0x08 or not csize:
                break                            # sizes in a data descriptor: cannot walk further safely
            pos += 30 + nlen + xlen + csize
        if not names:
            return 0
        complete = pos >= len(data.rstrip(b"\x00")) - 4
        z = self._add(node, node.depth + 1, "zip_archive", start, b"", f"ZIP archive without central directory (truncated or "
                      f"damaged); {len(names)} member(s) listed from local headers, {enc} password-protected", write=False,
                      typ="ZIP archive (incomplete)")
        for name, csize, usize, is_enc in names:
            self._add(z, z.depth + 1, "zip_member", 0, b"", f"{name} ({usize} bytes{', encrypted' if is_enc else ''}"
                      f"{'' if complete else '; data may be missing'})", write=False, typ="listed only")
        return pos - start

    def _zip_members(self, node: Payload, blob: bytes) -> None:
        try:
            zf = zipfile.ZipFile(io.BytesIO(blob))
        except zipfile.BadZipFile as exc:
            self.warnings.append(f"payload {node.id}: unreadable ZIP ({exc})")
            return
        encrypted = [i for i in zf.infolist() if i.flag_bits & 1]
        names = [i.filename for i in zf.infolist()]
        if encrypted:
            node.note += f"; {len(encrypted)} of {len(names)} members are password-protected"
        pwd = None
        if encrypted and self.passwords:
            for cand in self.passwords:
                try:
                    zf.read(encrypted[0], pwd=cand)
                    pwd = cand
                    node.note += " (opened with an analyst-supplied password)"
                    break
                except Exception:
                    continue
        for info in zf.infolist()[:500]:
            if info.is_dir():
                continue
            if info.flag_bits & 1 and pwd is None:
                self._add(node, node.depth + 1, "zip_member", 0, b"", f"{info.filename} (encrypted, {info.file_size} bytes; "
                          "not extracted - supply the password to open it)", write=False, typ="encrypted")
                continue
            if info.file_size > MAX_PAYLOAD:
                self.warnings.append(f"{info.filename}: larger than the extraction limit, skipped")
                continue
            try:
                content = zf.read(info, pwd=pwd)
            except Exception as exc:
                self.warnings.append(f"{info.filename}: {type(exc).__name__}: {exc}")
                continue
            self._child(node, "zip_member", info.header_offset, content, info.filename)

    def _pe_internals(self, node: Payload, image: bytes, full: bytes) -> list[tuple[int, int]]:
        """Extract non-trivial PE resources; returns the file ranges they occupy."""
        ranges: list[tuple[int, int]] = []
        try:
            import pefile
            pe = pefile.PE(data=image, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        except Exception as exc:
            self.warnings.append(f"payload {node.id}: PE resources not parsed ({type(exc).__name__})")
            return ranges
        root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
        if not root:
            return ranges
        for t in root.entries:
            tname = str(t.name) if t.name else pefile.RESOURCE_TYPE.get(t.id, str(t.id))
            if tname in ("RT_ICON", "RT_GROUP_ICON", "RT_VERSION", "RT_MANIFEST", "RT_STRING", "RT_DIALOG", "RT_MENU",
                         "RT_CURSOR", "RT_GROUP_CURSOR", "RT_ACCELERATOR"):
                continue
            for n in getattr(t, "directory", None).entries if hasattr(t, "directory") else []:
                nname = str(n.name) if n.name else str(n.id)
                for lang in getattr(n, "directory", None).entries if hasattr(n, "directory") else []:
                    d = lang.data.struct
                    if d.Size < self.min_resource:
                        continue
                    try:
                        blob = pe.get_data(d.OffsetToData, d.Size)
                    except Exception:
                        continue
                    off = pe.get_offset_from_rva(d.OffsetToData) if d.OffsetToData else 0
                    if off:
                        ranges.append((off, off + len(blob)))
                    self._child(node, "resource", off or 0, blob, f"resource {tname}/{nname}/{lang.id}")
        return ranges


def tree_rows(payloads: list[Payload]) -> list[dict]:
    return [p.row() for p in payloads]
