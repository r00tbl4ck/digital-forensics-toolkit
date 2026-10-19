"""File-system browsing through The Sleuth Kit (pytsk3), read-only, without mounting."""
from __future__ import annotations

import hashlib
from pathlib import Path

from dft.core.safety import safe_join, sanitize_filename
from dft.core.timeutil import from_unix


def _pytsk3():
    import pytsk3
    return pytsk3


TYPE_NAMES = {}


def open_fs(img_info, offset: int):
    tsk = _pytsk3()
    return tsk.FS_Info(img_info, offset=offset)


def fs_info(fs) -> dict:
    i = fs.info
    tsk = _pytsk3()
    names = {getattr(tsk, n): n.replace("TSK_FS_TYPE_", "") for n in dir(tsk) if n.startswith("TSK_FS_TYPE_")}
    return {"fs_type": names.get(i.ftype, str(i.ftype)), "block_size": i.block_size, "block_count": i.block_count,
            "first_inum": i.first_inum, "last_inum": i.last_inum, "root_inum": i.root_inum, "offset": getattr(i, "offset", None)}


def _meta_type(tsk, m):
    if m is None:
        return "?"
    return {tsk.TSK_FS_META_TYPE_REG: "file", tsk.TSK_FS_META_TYPE_DIR: "dir",
            tsk.TSK_FS_META_TYPE_LNK: "symlink"}.get(m.type, "other")


def walk_fs(fs, max_entries=500000, cancelled=None):
    """Yield dict records for every directory entry, including deleted ones."""
    tsk = _pytsk3()
    stack = [("/", fs.open_dir(path="/"))]
    seen_dirs = set()
    count = 0
    while stack:
        parent, d = stack.pop()
        for entry in d:
            if cancelled and cancelled():
                return
            name = entry.info.name.name.decode("utf-8", "replace")
            if name in (".", ".."):
                continue
            meta = entry.info.meta
            nflags = entry.info.name.flags
            deleted = bool(nflags & tsk.TSK_FS_NAME_FLAG_UNALLOC)
            meta_unalloc = bool(meta and meta.flags & tsk.TSK_FS_META_FLAG_UNALLOC)
            path = parent.rstrip("/") + "/" + name
            rec = {"path": path, "name": name, "inode": meta.addr if meta else None, "type": _meta_type(tsk, meta),
                   "size": meta.size if meta else 0, "deleted": deleted,
                   "meta_reallocated": deleted and not meta_unalloc and meta is not None,
                   "mode": oct(int(meta.mode)) if meta else "", "uid": meta.uid if meta else None, "gid": meta.gid if meta else None}
            if meta:
                for k, attr in (("mtime", "mtime"), ("atime", "atime"), ("ctime", "ctime"), ("crtime", "crtime")):
                    v = getattr(meta, attr, 0)
                    ns = getattr(meta, attr + "_nano", 0) or 0
                    rec[k] = from_unix(v + ns / 1e9, "us" if ns else "s").iso() if v else None
            yield rec, entry
            count += 1
            if count >= max_entries:
                return
            if rec["type"] == "dir" and meta and not deleted and meta.addr not in seen_dirs:
                seen_dirs.add(meta.addr)
                try:
                    stack.append((path, entry.as_directory()))
                except Exception:
                    pass


def read_file(fs, inode: int, max_bytes: int | None = None, slack: bool = False) -> bytes:
    tsk = _pytsk3()
    f = fs.open_meta(inode=inode)
    size = f.info.meta.size
    flags = tsk.TSK_FS_FILE_READ_FLAG_SLACK if slack else tsk.TSK_FS_FILE_READ_FLAG_NONE
    if slack:
        alloc = allocated_size(f, fs.info.block_size)
        size = alloc
    n = size if max_bytes is None else min(size, max_bytes)
    out = bytearray()
    off = 0
    while off < n:
        chunk = f.read_random(off, min(4 << 20, n - off), tsk.TSK_FS_ATTR_TYPE_DEFAULT, -1, flags)
        if not chunk:
            break
        out += chunk
        off += len(chunk)
    return bytes(out)


def allocated_size(f, block_size) -> int:
    tot = 0
    for attr in f:
        try:
            if attr.info.type not in (128, 1, 4352):  # NTFS $DATA, default, ext/FAT default
                pass
            for run in attr:
                tot += run.len * block_size
        except Exception:
            continue
        break  # first (default) attribute only
    return tot


def file_runs(f) -> list[tuple[int, int]]:
    runs = []
    for attr in f:
        try:
            for run in attr:
                if run.len and run.addr:
                    runs.append((run.addr, run.len))
        except Exception:
            continue
    return runs


def slack_bytes(fs, entry) -> bytes:
    """Return the file-slack region (bytes between EOF and end of last allocated cluster)."""
    meta = entry.info.meta
    if not meta or meta.size == 0:
        return b""
    data = read_file(fs, meta.addr, slack=True)
    return data[meta.size:]


def export_file(fs, inode: int, dest_dir: Path, rel_path: str, max_bytes: int = 2 << 30) -> dict:
    data = read_file(fs, inode, max_bytes)
    parts = [sanitize_filename(p) for p in rel_path.strip("/").split("/") if p]
    target = safe_join(dest_dir, *parts) if parts else dest_dir / f"inode_{inode}"
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        target = target.with_name(f"{target.name}.inode{inode}")
    target.write_bytes(data)
    return {"path": str(target), "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def unallocated_ranges(fs, part_offset: int, max_files=500000, cancelled=None) -> list[tuple[int, int]]:
    """Approximate unallocated byte ranges = all FS blocks minus blocks used by allocated files.

    File-system metadata structures not represented as TSK files may be
    included in the result; ranges are therefore a superset of truly
    unallocated space (documented limitation).
    """
    bs = fs.info.block_size
    total = fs.info.block_count
    used = bytearray((total + 7) // 8)

    def mark(a, n):
        for b in range(a, min(a + n, total)):
            used[b >> 3] |= 1 << (b & 7)

    tsk = _pytsk3()
    for rec, entry in walk_fs(fs, max_files, cancelled):
        if rec["deleted"] or entry.info.meta is None:
            continue
        try:
            f = fs.open_meta(inode=entry.info.meta.addr)
            for a, n in file_runs(f):
                mark(a, n)
        except Exception:
            continue
    # TSK virtual files for FAT ($MBR,$FAT1,$FAT2) / NTFS system files are reached by the walk when present.
    ranges, start = [], None
    for b in range(total):
        u = used[b >> 3] & (1 << (b & 7))
        if not u and start is None:
            start = b
        elif u and start is not None:
            ranges.append((part_offset + start * bs, part_offset + b * bs))
            start = None
    if start is not None:
        ranges.append((part_offset + start * bs, part_offset + total * bs))
    return ranges
