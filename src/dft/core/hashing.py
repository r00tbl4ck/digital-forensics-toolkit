"""Streaming multi-algorithm hashing (never loads whole files into memory)."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Callable, Iterable

ALGORITHMS = ("md5", "sha1", "sha256", "sha512", "blake2b")
CHUNK = 4 * 1024 * 1024


def _new(alg: str):
    if alg == "blake2b":
        return hashlib.blake2b()
    if alg == "blake2s":
        return hashlib.blake2s()
    if alg in ("md5", "sha1", "sha256", "sha512", "sha3_256"):
        return hashlib.new(alg)
    raise ValueError(f"unsupported hash algorithm: {alg}")


def hash_stream(fh, algorithms: Iterable[str] = ALGORITHMS, progress: Callable[[int], None] | None = None,
                cancelled: Callable[[], bool] | None = None, length: int | None = None) -> dict[str, str]:
    hs = {a: _new(a) for a in algorithms}
    done = 0
    while True:
        want = CHUNK if length is None else min(CHUNK, length - done)
        if want <= 0:
            break
        buf = fh.read(want)
        if not buf:
            break
        for h in hs.values():
            h.update(buf)
        done += len(buf)
        if progress:
            progress(done)
        if cancelled and cancelled():
            from dft.core.errors import AnalysisCancelled
            raise AnalysisCancelled("hashing cancelled")
    return {a: h.hexdigest() for a, h in hs.items()}


def hash_file(path: str | Path, algorithms: Iterable[str] = ALGORITHMS, progress=None, cancelled=None) -> dict[str, str]:
    from dft.core.safety import open_readonly
    with open_readonly(path) as fh:
        return hash_stream(fh, algorithms, progress, cancelled)


def hash_bytes(data: bytes, algorithms: Iterable[str] = ALGORITHMS) -> dict[str, str]:
    out = {}
    for a in algorithms:
        h = _new(a)
        h.update(data)
        out[a] = h.hexdigest()
    return out


def hash_directory(path: str | Path, algorithms: Iterable[str] = ("sha256",), cancelled=None) -> dict:
    """Deterministic manifest hash of a directory tree (logical acquisition).

    Returns per-file hashes and a manifest hash computed over the sorted
    ``relative_path\\0sha256\\n`` lines, which lets a whole directory evidence
    item be verified later.
    """
    root = Path(path)
    files = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            try:
                files[p.relative_to(root).as_posix()] = hash_file(p, algorithms, cancelled=cancelled)
            except OSError as exc:
                files[p.relative_to(root).as_posix()] = {"error": str(exc)}
    manifest = hashlib.sha256()
    for rel, hs in files.items():
        manifest.update(f"{rel}\0{hs.get('sha256', '')}\n".encode())
    return {"files": files, "manifest_sha256": manifest.hexdigest(), "file_count": len(files)}
