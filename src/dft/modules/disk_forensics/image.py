"""Read-only disk image access: raw, split raw (.001/.002...) and EWF (E01 via libewf)."""
from __future__ import annotations

import re
from pathlib import Path

from dft.core.safety import open_readonly


class RawImage:
    kind = "raw"

    def __init__(self, path: Path):
        self.path = Path(path)
        self.segments = self._segments()
        self.sizes = [p.stat().st_size for p in self.segments]
        self.size = sum(self.sizes)
        self._fhs = [open_readonly(p) for p in self.segments]
        if len(self.segments) > 1:
            self.kind = "split raw"

    def _segments(self):
        m = re.match(r"^(.*)\.(\d{3})$", self.path.name)
        if not m:
            return [self.path]
        segs, n = [], int(m.group(2))
        width = len(m.group(2))
        while True:
            p = self.path.with_name(f"{m.group(1)}.{n:0{width}d}")
            if not p.exists():
                break
            segs.append(p)
            n += 1
        return segs or [self.path]

    def read(self, offset: int, length: int) -> bytes:
        out = bytearray()
        base = 0
        for fh, sz in zip(self._fhs, self.sizes):
            if offset < base + sz and length > 0:
                rel = max(0, offset - base)
                n = min(length, sz - rel)
                fh.seek(rel)
                chunk = fh.read(n)
                out += chunk
                offset += len(chunk)
                length -= len(chunk)
            base += sz
        return bytes(out)

    def metadata(self) -> dict:
        return {"format": self.kind, "segments": [str(s) for s in self.segments], "size": self.size}

    def close(self):
        for f in self._fhs:
            f.close()


class EWFImage:
    kind = "ewf"

    def __init__(self, path: Path):
        import pyewf
        self.path = Path(path)
        names = pyewf.glob(str(self.path))
        self.handle = pyewf.handle()
        self.handle.open(names)
        self.segments = names
        self.size = self.handle.get_media_size()

    def read(self, offset: int, length: int) -> bytes:
        self.handle.seek(offset)
        return self.handle.read(length)

    def metadata(self) -> dict:
        md = {"format": "EWF (E01)", "segments": self.segments, "size": self.size}
        for k in ("case_number", "description", "examiner_name", "evidence_number", "notes", "acquiry_date",
                  "system_date", "acquiry_operating_system", "acquiry_software", "acquiry_software_version", "model", "serial_number"):
            try:
                v = self.handle.get_header_value(k)
                if v:
                    md[k] = v
            except Exception:
                pass
        for h in ("MD5", "SHA1"):
            try:
                v = self.handle.get_hash_value(h)
                if v:
                    md[f"stored_{h.lower()}"] = v
            except Exception:
                pass
        try:
            md["bytes_per_sector"] = self.handle.get_bytes_per_sector()
        except Exception:
            pass
        return md

    def close(self):
        self.handle.close()


def open_image(path: str | Path):
    p = Path(path)
    with open_readonly(p) as fh:
        head = fh.read(8)
    if head.startswith(b"EVF\x09\x0d\x0a\xff\x00") or head.startswith(b"EVF2"):
        return EWFImage(p)
    return RawImage(p)


def tsk_img(image):
    """Wrap an image object as a pytsk3.Img_Info."""
    import pytsk3

    class _Img(pytsk3.Img_Info):
        def __init__(self, img):
            self._img = img
            super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

        def close(self):
            pass

        def read(self, offset, size):
            return self._img.read(offset, size)

        def get_size(self):
            return self._img.size

    return _Img(image)
