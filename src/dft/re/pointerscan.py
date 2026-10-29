"""Pointer scanner: find chains  module+base -> +o1 -> +o2 ... -> target  that survive restarts.

1. Pointer map: every aligned pointer-sized value in readable memory that points into
   a mapped region (addresses and values kept as sorted numpy arrays).
2. Backwards breadth-first search from the target: at each level, find pointers whose
   value lies in [node - max_offset, node]; pointers stored inside a loaded module
   (executable / library / Wine PE image) are "static" and end a path.
3. Rescan: re-evaluate saved paths in a new session (e.g. after restarting the game)
   and keep those that still lead to the new address or value.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from dft.re.memscan import CHUNK, modules


@dataclass
class PointerPath:
    module: str
    base_offset: int
    offsets: list[int]                 # applied in order after reading the base pointer (Cheat Engine order: first..last)

    @property
    def base_expr(self) -> str:
        return f'"{self.module}"+{self.base_offset:X}'

    def text(self) -> str:
        return self.base_expr + "".join(f" -> {o:+X}" if o < 0 else f" -> +{o:X}" for o in self.offsets)

    def row(self) -> dict:
        return {"base": self.base_expr, "offsets": " ".join(f"{o:X}" for o in self.offsets), "levels": len(self.offsets),
                "path": self.text()}


class PointerMap:
    def __init__(self, proc, ptr_size: int = 8, cancelled=None, progress=None, max_pointers: int = 80_000_000):
        self.proc = proc
        self.ptr_size = ptr_size
        self.cancelled = cancelled or (lambda: False)
        self.progress = progress or (lambda p, m: None)
        self.max_pointers = max_pointers
        self.addrs = np.zeros(0, dtype=np.uint64)
        self.vals = np.zeros(0, dtype=np.uint64)
        self.static: list[tuple[int, int, str]] = []        # (start, end, module name) of module-backed regions

    def build(self) -> "PointerMap":
        regions = [r for r in self.proc.regions() if r.readable]
        starts = np.array([r.start for r in regions], dtype=np.uint64)
        ends = np.array([r.end for r in regions], dtype=np.uint64)
        mods = modules(self.proc)
        for r in regions:
            m = next((m for m in mods if m.base <= r.start < m.end and r.path.replace(" (deleted)", "") == m.path), None)
            if m:
                self.static.append((r.start, r.end, m.name))
        dt = np.dtype("<u8" if self.ptr_size == 8 else "<u4")
        scan = [r for r in regions if r.writable or any(s[0] == r.start for s in self.static)]
        total = sum(r.size for r in scan) or 1
        done, aa, vv, count = 0, [], [], 0
        lo, hi = int(starts.min()) if starts.size else 0, int(ends.max()) if ends.size else 0
        for r in scan:
            off = r.start
            while off < r.end:
                if self.cancelled():
                    raise InterruptedError("cancelled")
                n = min(CHUNK, r.end - off)
                data = self.proc.read(off, n)
                if data:
                    k = len(data) // self.ptr_size
                    v = np.frombuffer(data, dtype=dt, count=k).astype(np.uint64)
                    m = (v >= lo) & (v < hi)
                    if m.any():
                        idx = np.nonzero(m)[0]
                        cand = v[idx]
                        ri = np.searchsorted(starts, cand, side="right") - 1        # region containing the value?
                        ok = (ri >= 0) & (cand < ends[np.clip(ri, 0, None)])
                        idx, cand = idx[ok], cand[ok]
                        aa.append(np.uint64(off) + idx.astype(np.uint64) * np.uint64(self.ptr_size))
                        vv.append(cand)
                        count += cand.size
                        if count > self.max_pointers:
                            raise MemoryError(f"more than {self.max_pointers:,} pointers: restrict the scan")
                off += n
                done += n
                self.progress(min(60, done * 60 // total), f"pointer map: {done >> 20}/{total >> 20} MiB, {count:,} pointers")
        self.addrs = np.concatenate(aa) if aa else np.zeros(0, dtype=np.uint64)
        vals = np.concatenate(vv) if vv else np.zeros(0, dtype=np.uint64)
        order = np.argsort(vals, kind="stable")
        self.vals, self.addrs = vals[order], self.addrs[order]
        self._sstarts = np.array([s[0] for s in self.static], dtype=np.uint64)
        self._sends = np.array([s[1] for s in self.static], dtype=np.uint64)
        return self

    def static_module(self, addr: int) -> tuple[str, int] | None:
        i = int(np.searchsorted(self._sstarts, np.uint64(addr), side="right")) - 1
        if i >= 0 and addr < int(self._sends[i]):
            name = self.static[i][2]
            base = next(m.base for m in modules(self.proc) if m.name == name) if not hasattr(self, "_bases") else self._bases[name]
            return name, addr - base
        return None

    def scan(self, target: int, max_level: int = 4, max_offset: int = 0x1000, max_results: int = 5000,
             max_nodes_per_level: int = 200_000, allow_negative: bool = False) -> list[PointerPath]:
        self._bases = {}
        for m in modules(self.proc):
            self._bases.setdefault(m.name, m.base)
        results: list[PointerPath] = []
        seen_paths = set()
        frontier = {int(target): []}                       # node address -> offsets from node to target (last first)
        visited = {int(target)}
        for level in range(1, max_level + 1):
            if self.cancelled():
                raise InterruptedError("cancelled")
            nxt: dict[int, list[int]] = {}
            for node, chain in frontier.items():
                lo = node - max_offset
                hi = node + (max_offset if allow_negative else 0)
                i = int(np.searchsorted(self.vals, np.uint64(max(lo, 0)), side="left"))
                j = int(np.searchsorted(self.vals, np.uint64(hi), side="right"))
                for k in range(i, j):
                    p_addr, p_val = int(self.addrs[k]), int(self.vals[k])
                    off = node - p_val
                    new_chain = [off] + chain
                    st = self.static_module(p_addr)
                    if st:
                        key = (st[0], st[1], tuple(new_chain))
                        if key not in seen_paths:
                            seen_paths.add(key)
                            results.append(PointerPath(st[0], st[1], new_chain))
                            if len(results) >= max_results:
                                return self._sorted(results)
                    if p_addr not in visited and len(nxt) < max_nodes_per_level:
                        visited.add(p_addr)
                        nxt[p_addr] = new_chain
            self.progress(60 + level * 40 // max_level, f"level {level}: {len(results)} paths, {len(nxt):,} candidates")
            frontier = nxt
            if not frontier:
                break
        return self._sorted(results)

    @staticmethod
    def _sorted(paths):
        return sorted(paths, key=lambda p: (len(p.offsets), sum(abs(o) for o in p.offsets), p.module, p.base_offset))


def resolve_path(resolver, path: PointerPath) -> int | None:
    from dft.re.cheat import CheatError
    try:
        addr = resolver.read_ptr(resolver.eval(path.base_expr))
        for i, o in enumerate(path.offsets):
            addr = resolver.read_ptr(addr + o) if i < len(path.offsets) - 1 else addr + o
        return addr
    except CheatError:
        return None


def rescan(proc, paths: list[PointerPath], ptr_size: int, address: int | None = None, value_bytes: bytes | None = None) -> list[PointerPath]:
    """Keep paths that now lead to ``address`` (or to memory holding ``value_bytes``)."""
    from dft.re.cheat import Resolver
    r = Resolver(proc, ptr_size)
    keep = []
    for p in paths:
        a = resolve_path(r, p)
        if a is None:
            continue
        if address is not None and a == address:
            keep.append(p)
        elif value_bytes is not None and proc.read(a, len(value_bytes)) == value_bytes:
            keep.append(p)
    return keep
