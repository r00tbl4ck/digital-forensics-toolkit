"""Security helpers: read-only access, path containment, safe archive handling."""
from __future__ import annotations

import io
import os
import stat
import tarfile
import tempfile
import zipfile
from contextlib import contextmanager
from pathlib import Path

from dft.core.errors import PathSecurityError, ValidationError

MAX_ARCHIVE_MEMBERS = 100_000
MAX_ARCHIVE_TOTAL = 20 * 1024 ** 3
MAX_COMPRESSION_RATIO = 200


def open_readonly(path: str | Path):
    """Open a file strictly read-only, avoiding atime updates where the OS allows."""
    flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    noatime = getattr(os, "O_NOATIME", 0)
    try:
        fd = os.open(str(path), flags | noatime)
    except PermissionError:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if noatime and exc.errno == 1:  # EPERM: O_NOATIME needs ownership
            fd = os.open(str(path), flags)
        else:
            raise
    return os.fdopen(fd, "rb", buffering=0)


def safe_join(base: str | Path, *parts: str) -> Path:
    """Join ``parts`` to ``base`` and refuse results outside ``base``."""
    base_r = Path(base).resolve()
    cleaned = []
    for part in parts:
        part = str(part).replace("\\", "/")
        for seg in part.split("/"):
            if seg in ("", "."):
                continue
            if seg == ".." or "\x00" in seg:
                raise PathSecurityError(f"unsafe path component: {seg!r}")
            if len(seg) >= 2 and seg[1] == ":":
                seg = seg.replace(":", "_")
            cleaned.append(seg)
    target = base_r.joinpath(*cleaned).resolve()
    if target != base_r and base_r not in target.parents:
        raise PathSecurityError(f"path escapes base directory: {target}")
    return target


def sanitize_filename(name: str, max_len: int = 200) -> str:
    bad = '<>:"/\\|?*\x00'
    out = "".join("_" if (c in bad or ord(c) < 32) else c for c in name).strip(" .")
    return (out or "unnamed")[:max_len]


def make_readonly(path: Path) -> None:
    mode = path.stat().st_mode
    path.chmod(mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def validate_text(value: str, field: str, max_len: int = 10000, required: bool = False) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be text")
    value = value.strip()
    if required and not value:
        raise ValidationError(f"{field} is required")
    if len(value) > max_len:
        raise ValidationError(f"{field} exceeds {max_len} characters")
    if "\x00" in value:
        raise ValidationError(f"{field} contains NUL bytes")
    return value


@contextmanager
def secure_tempdir(parent: Path | None = None, prefix: str = "dft-"):
    d = Path(tempfile.mkdtemp(prefix=prefix, dir=str(parent) if parent else None))
    os.chmod(d, 0o700)
    try:
        yield d
    finally:
        import shutil
        shutil.rmtree(d, ignore_errors=True)


def safe_extract_zip(zf: zipfile.ZipFile, dest: Path, max_total: int = MAX_ARCHIVE_TOTAL) -> list[Path]:
    """Extract a zip with traversal, symlink, member-count and zip-bomb protection."""
    infos = zf.infolist()
    if len(infos) > MAX_ARCHIVE_MEMBERS:
        raise PathSecurityError("archive has too many members")
    total = 0
    out = []
    for info in infos:
        total += info.file_size
        if total > max_total:
            raise PathSecurityError("archive expands beyond the configured size limit")
        if info.compress_size and info.file_size / max(info.compress_size, 1) > MAX_COMPRESSION_RATIO:
            raise PathSecurityError(f"suspicious compression ratio for {info.filename}")
        if (info.external_attr >> 16) & 0o170000 == 0o120000:
            continue  # skip symlinks
        target = safe_join(dest, info.filename)
        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info) as src, open(target, "wb") as dst:
            while chunk := src.read(1024 * 1024):
                dst.write(chunk)
        out.append(target)
    return out


def safe_extract_tar(tf: tarfile.TarFile, dest: Path, max_total: int = MAX_ARCHIVE_TOTAL) -> list[Path]:
    """Extract only regular files and dirs from a tar, refusing traversal and links."""
    total = 0
    out = []
    for n, m in enumerate(tf):
        if n > MAX_ARCHIVE_MEMBERS:
            raise PathSecurityError("archive has too many members")
        if not (m.isfile() or m.isdir()):
            continue
        target = safe_join(dest, m.name)
        if m.isdir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        total += m.size
        if total > max_total:
            raise PathSecurityError("archive expands beyond the configured size limit")
        target.parent.mkdir(parents=True, exist_ok=True)
        src = tf.extractfile(m)
        if src is None:
            continue
        with src, open(target, "wb") as dst:
            while chunk := src.read(1024 * 1024):
                dst.write(chunk)
        out.append(target)
    return out


def read_head(path: str | Path, n: int = 4096) -> bytes:
    with open_readonly(path) as fh:
        return fh.read(n)


class LimitedReader(io.RawIOBase):
    """Wrap a stream and refuse to read beyond ``limit`` bytes (decompression bombs)."""

    def __init__(self, raw, limit: int):
        self.raw, self.limit, self.count = raw, limit, 0

    def readable(self):
        return True

    def readinto(self, b):
        data = self.raw.read(len(b))
        self.count += len(data)
        if self.count > self.limit:
            raise PathSecurityError("stream exceeds configured size limit")
        b[: len(data)] = data
        return len(data)
