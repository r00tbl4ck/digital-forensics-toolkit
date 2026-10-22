"""ctypes binding for the optional C++ library ``libdft_native``.

Search order: ``$DFT_NATIVE_LIB``, this package directory, ``native/cpp/build``.
If the library is absent or fails its self-test, :func:`available` returns
False and callers use their pure-Python implementations.
"""
from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path

_LIB = None
_PATH = None
_TRIED = False
_NAMES = {"win32": "dft_native.dll", "darwin": "libdft_native.dylib"}


def _candidates():
    name = _NAMES.get(sys.platform, "libdft_native.so")
    env = os.environ.get("DFT_NATIVE_LIB")
    if env:
        yield Path(env)
    here = Path(__file__).resolve().parent
    yield here / name
    yield here.parents[2] / "native" / "cpp" / "build" / name
    yield here.parents[2] / "native" / "cpp" / "build" / "Release" / name


def _load():
    global _LIB, _PATH, _TRIED
    if _TRIED:
        return _LIB
    _TRIED = True
    if os.environ.get("DFT_DISABLE_NATIVE"):
        return None
    for p in _candidates():
        if not p.is_file():
            continue
        try:
            lib = ctypes.CDLL(str(p))
            lib.dft_native_version.restype = ctypes.c_int
            lib.dft_entropy.restype = ctypes.c_double
            lib.dft_entropy.argtypes = [ctypes.c_char_p, ctypes.c_uint64]
            lib.dft_histogram.restype = ctypes.c_int64
            lib.dft_histogram.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint64)]
            lib.dft_block_entropy.restype = ctypes.c_int64
            lib.dft_block_entropy.argtypes = [ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_int64, ctypes.POINTER(ctypes.c_double)]
            lib.dft_find_all.restype = ctypes.c_int64
            lib.dft_find_all.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_int64,
                                         ctypes.POINTER(ctypes.c_uint64)]
            if lib.dft_native_version() < 1 or abs(lib.dft_entropy(b"\x00\x01", 2) - 1.0) > 1e-9:
                continue
            _LIB, _PATH = lib, str(p)
            return lib
        except OSError:
            continue
    return None


def available() -> bool:
    return _load() is not None


def library_path() -> str | None:
    _load()
    return _PATH


def entropy(data: bytes) -> float:
    return _load().dft_entropy(data, len(data))


def histogram(path: str, limit: int = 0) -> tuple[list[int], int]:
    arr = (ctypes.c_uint64 * 256)()
    n = _load().dft_histogram(os.fsencode(path), limit, arr)
    if n < 0:
        raise OSError(f"cannot read {path}")
    return list(arr), n


def block_entropy(path: str, block: int, step: int, max_blocks: int) -> list[float]:
    out = (ctypes.c_double * max_blocks)()
    n = _load().dft_block_entropy(os.fsencode(path), block, step, max_blocks, out)
    if n < 0:
        raise OSError(f"cannot read {path}")
    return list(out[:n])


def find_all(path: str, pattern: bytes, start: int = 0, max_hits: int = 10000) -> list[int]:
    out = (ctypes.c_uint64 * max_hits)()
    n = _load().dft_find_all(os.fsencode(path), pattern, len(pattern), start, max_hits, out)
    if n < 0:
        raise OSError(f"cannot read {path}")
    return list(out[:n])
