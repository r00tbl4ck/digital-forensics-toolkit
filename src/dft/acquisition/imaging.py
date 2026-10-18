"""Bit-for-bit acquisition of a device or file into a raw image.

This produces a *physical* (bit-for-bit) image when the source is a block
device, and a byte-exact copy when the source is a regular file. Hashes are
computed on the fly from the bytes read; the image is re-hashed afterwards
to verify. Read errors are logged with their offsets and the unreadable
sectors are filled with zeros (the log documents exactly which ranges).

Limitations (documented in every acquisition log):
* This tool does not provide a hardware write-blocker. Imaging a physical
  device should be done through a write-blocker; on Linux the source is at
  least opened O_RDONLY and the tool can set the block device read-only
  (``blockdev --setro``) beforehand if run with privileges.
* HPA/DCO hidden areas are not detected or unlocked.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import stat
from pathlib import Path

from dft import __version__
from dft.core.errors import AnalysisCancelled, ValidationError
from dft.core.hashing import hash_file
from dft.core.timeutil import now_iso

SECTOR = 512


def _device_size(fd: int) -> int:
    return os.lseek(fd, 0, os.SEEK_END)


def acquire_image(source: str | Path, dest: str | Path, block_size: int = 1 << 20, algorithms=("md5", "sha1", "sha256"),
                  examiner: str = "", notes: str = "", progress=None, cancelled=None) -> dict:
    src = Path(source)
    dest = Path(dest)
    if not src.exists():
        raise ValidationError(f"source does not exist: {src}")
    if dest.exists():
        raise ValidationError(f"destination already exists (refusing to overwrite): {dest}")
    if dest.resolve() == src.resolve():
        raise ValidationError("destination equals source")
    st = os.stat(src)
    is_block = stat.S_ISBLK(st.st_mode)
    fd = os.open(str(src), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    log = {
        "tool": f"DFT imaging {__version__}", "host": platform.node(), "os": platform.platform(),
        "source": str(src), "source_is_block_device": is_block, "destination": str(dest),
        "examiner": examiner, "notes": notes, "block_size": block_size, "started_at": now_iso(),
        "acquisition_type": "physical (bit-for-bit image)" if is_block else "byte-exact copy of a file (logical)",
        "read_errors": [], "limitations": [
            "No hardware write-blocker is provided by this software.",
            "HPA/DCO areas are not detected.",
            "Unreadable sectors are zero-filled and listed in read_errors.",
        ],
    }
    hashers = {a: hashlib.new(a) for a in algorithms}
    try:
        total = _device_size(fd)
        os.lseek(fd, 0, os.SEEK_SET)
        log["source_size"] = total
        done = 0
        with open(dest, "xb") as out:
            while done < total:
                if cancelled and cancelled():
                    raise AnalysisCancelled("acquisition cancelled")
                want = min(block_size, total - done)
                try:
                    os.lseek(fd, done, os.SEEK_SET)
                    buf = os.read(fd, want)
                    if len(buf) < want and done + len(buf) < total:
                        raise OSError("short read")
                except OSError:
                    buf = bytearray()
                    for off in range(done, done + want, SECTOR):
                        n = min(SECTOR, done + want - off)
                        try:
                            os.lseek(fd, off, os.SEEK_SET)
                            s = os.read(fd, n)
                            if len(s) != n:
                                raise OSError("short read")
                        except OSError as exc:
                            log["read_errors"].append({"offset": off, "length": n, "error": str(exc)})
                            s = b"\x00" * n
                        buf += s
                    buf = bytes(buf)
                out.write(buf)
                for h in hashers.values():
                    h.update(buf)
                done += len(buf)
                if progress:
                    progress(int(done * 95 / max(total, 1)), f"imaged {done:,} / {total:,} bytes")
    except BaseException:
        if dest.exists():
            dest.unlink()
        raise
    finally:
        os.close(fd)
    log["acquisition_hashes"] = {a: h.hexdigest() for a, h in hashers.items()}
    if progress:
        progress(96, "verifying image")
    verify = hash_file(dest, algorithms)
    log["verification_hashes"] = verify
    log["verified"] = verify == log["acquisition_hashes"]
    log["finished_at"] = now_iso()
    os.chmod(dest, 0o444)
    log_path = dest.with_suffix(dest.suffix + ".acquisition.json")
    log_path.write_text(json.dumps(log, indent=2))
    log["log_path"] = str(log_path)
    if progress:
        progress(100, "done")
    return log
