"""Binary utilities: chunked pattern search, binary diff, strings."""
from __future__ import annotations

import re
from pathlib import Path

from dft.core.safety import open_readonly

CHUNK = 4 * 1024 * 1024


def parse_hex_pattern(s: str) -> bytes:
    s = re.sub(r"(0x|\\x|[\s,:])", "", s.strip(), flags=re.I)
    if len(s) % 2 or not re.fullmatch(r"[0-9a-fA-F]*", s):
        raise ValueError("hex pattern must contain an even number of hex digits")
    return bytes.fromhex(s)


def search_file(path: str | Path, pattern: bytes, start: int = 0, max_hits: int = 10000, cancelled=None) -> list[int]:
    if not pattern:
        return []
    try:
        from dft.native import accel
        if accel.available():
            return accel.find_all(str(path), pattern, start, max_hits)
    except Exception:
        pass
    hits = []
    with open_readonly(path) as fh:
        pos = start
        overlap = len(pattern) - 1
        while len(hits) < max_hits:
            if cancelled and cancelled():
                break
            fh.seek(pos)
            buf = fh.read(CHUNK + overlap)
            if len(buf) < len(pattern):
                break
            i = buf.find(pattern)
            while i != -1 and i < CHUNK and len(hits) < max_hits:
                hits.append(pos + i)
                i = buf.find(pattern, i + 1)
            pos += CHUNK
    return hits


def binary_diff(a: str | Path, b: str | Path, max_ranges: int = 10000) -> dict:
    """Compare two files byte-by-byte; return differing ranges (offset, length)."""
    ranges = []
    sa, sb = Path(a).stat().st_size, Path(b).stat().st_size
    with open_readonly(a) as fa, open_readonly(b) as fb:
        off = 0
        cur = None
        while True:
            x, y = fa.read(CHUNK), fb.read(CHUNK)
            if not x and not y:
                break
            n = min(len(x), len(y))
            if x[:n] != y[:n]:
                # locate differences in 4 KiB blocks first for speed
                for blk in range(0, n, 4096):
                    xb, yb = x[blk:blk + 4096], y[blk:blk + 4096]
                    if xb == yb:
                        if cur:
                            ranges.append(cur)
                            cur = None
                        continue
                    for i in range(len(xb)):
                        if xb[i] != yb[i]:
                            if cur and cur[0] + cur[1] == off + blk + i:
                                cur = (cur[0], cur[1] + 1)
                            else:
                                if cur:
                                    ranges.append(cur)
                                cur = (off + blk + i, 1)
                        elif cur:
                            ranges.append(cur)
                            cur = None
                    if len(ranges) >= max_ranges:
                        break
            elif cur:
                ranges.append(cur)
                cur = None
            off += n
            if len(x) != len(y):
                break
            if len(ranges) >= max_ranges:
                break
    if cur:
        ranges.append(cur)
    differing = sum(r[1] for r in ranges)
    return {"size_a": sa, "size_b": sb, "identical": sa == sb and not ranges, "diff_ranges": ranges[:max_ranges],
            "differing_bytes_in_common_length": differing, "size_difference": sb - sa,
            "truncated": len(ranges) >= max_ranges}


def extract_strings(data: bytes, min_len: int = 5, unicode: bool = True, limit: int = 200000) -> list[tuple[int, str, str]]:
    """Return (offset, encoding, string) tuples for ASCII and UTF-16LE strings."""
    out = []
    for m in re.finditer(rb"[\x20-\x7e\t]{%d,}" % min_len, data):
        out.append((m.start(), "ascii", m.group().decode("ascii")))
        if len(out) >= limit:
            return out
    if unicode:
        for m in re.finditer(rb"(?:[\x20-\x7e\t]\x00){%d,}" % min_len, data):
            out.append((m.start(), "utf-16le", m.group().decode("utf-16le")))
            if len(out) >= limit:
                break
    out.sort()
    return out


def strings_from_file(path, min_len=5, unicode=True, limit=200000, max_bytes=256 << 20):
    res = []
    with open_readonly(path) as fh:
        base = 0
        while base < max_bytes and len(res) < limit:
            buf = fh.read(CHUNK)
            if not buf:
                break
            for off, enc, s in extract_strings(buf, min_len, unicode, limit - len(res)):
                res.append((base + off, enc, s))
            base += len(buf)
    return res
