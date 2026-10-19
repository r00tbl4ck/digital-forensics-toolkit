"""Builders for synthetic, fully-known disk evidence (used by tests, sample data and the demo case).

Everything produced here is generated from scratch: no real evidence or
personal data is involved.
"""
from __future__ import annotations

import binascii
import struct
import uuid

SECTOR = 512


def _83(name: str) -> bytes:
    base, _, ext = name.upper().partition(".")
    return base[:8].ljust(8).encode() + ext[:3].ljust(3).encode()


def _dos_dt(y=2024, mo=3, d=14, h=10, mi=30, s=20):
    return ((y - 1980) << 9) | (mo << 5) | d, (h << 11) | (mi << 5) | (s // 2)


def _dirent(name: bytes, attr: int, cluster: int, size: int, dt=(2024, 3, 14, 10, 30, 20), deleted=False) -> bytes:
    date, time = _dos_dt(*dt)
    if deleted:
        name = b"\xe5" + name[1:]
    return struct.pack("<11sBBBHHHHHHHI", name, attr, 0, 0, time, date, date, 0, time, date, cluster, size)


def build_fat16(files: dict[str, bytes], deleted: dict[str, bytes] | None = None, subdir: dict[str, bytes] | None = None,
                total_sectors: int = 20480, hidden_sectors: int = 0, label: str = "DFTEVIDENCE", slack_fill: bytes = b"") -> bytes:
    """Create a FAT16 volume. ``deleted`` files have their entry marked 0xE5 and FAT chain freed
    but their data left in place (as a real deletion would). ``slack_fill`` is written after the
    last file's EOF inside its final cluster to create file-slack residue."""
    deleted = deleted or {}
    spc, reserved, nfats, root_entries = 4, 1, 2, 512
    cluster_size = spc * SECTOR
    root_secs = root_entries * 32 // SECTOR
    clusters_est = total_sectors // spc
    fat_secs = (clusters_est * 2 + SECTOR - 1) // SECTOR
    data_start = reserved + nfats * fat_secs + root_secs
    img = bytearray(total_sectors * SECTOR)
    bs = bytearray(SECTOR)
    bs[0:3] = b"\xeb\x3c\x90"
    bs[3:11] = b"MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII", bs, 11, SECTOR, spc, reserved, nfats, root_entries,
                     total_sectors if total_sectors < 65536 else 0, 0xF8, fat_secs, 32, 64, hidden_sectors,
                     0 if total_sectors < 65536 else total_sectors)
    struct.pack_into("<BBBI11s8s", bs, 36, 0x80, 0, 0x29, 0x1234ABCD, label[:11].ljust(11).encode(), b"FAT16   ")
    bs[510:512] = b"\x55\xaa"
    img[0:SECTOR] = bs
    fat = [0] * (clusters_est + 2)
    fat[0], fat[1] = 0xFFF8, 0xFFFF
    nxt = 2

    def alloc(data: bytes, keep_chain=True) -> int:
        nonlocal nxt
        n = max(1, (len(data) + cluster_size - 1) // cluster_size)
        first = nxt
        for i in range(n):
            c = first + i
            fat[c] = (c + 1) if (i < n - 1) else 0xFFFF
            if not keep_chain:
                fat[c] = 0
        off = (data_start + (first - 2) * spc) * SECTOR
        img[off:off + len(data)] = data
        nxt += n
        return first

    root = bytearray()
    root += _dirent(label[:11].ljust(11).encode(), 0x08, 0, 0)
    last_off_end = None
    for name, data in files.items():
        c = alloc(data)
        root += _dirent(_83(name), 0x20, c, len(data))
        last_off_end = (data_start + (c - 2) * spc) * SECTOR + len(data), c
    if subdir is not None:
        dc = alloc(b"\x00" * cluster_size)
        sub = bytearray()
        sub += _dirent(b".          ", 0x10, dc, 0)
        sub += _dirent(b"..         ", 0x10, 0, 0)
        for name, data in subdir.items():
            c = alloc(data)
            sub += _dirent(_83(name), 0x20, c, len(data))
        off = (data_start + (dc - 2) * spc) * SECTOR
        img[off:off + len(sub)] = sub
        root += _dirent(b"DOCS       ", 0x10, dc, 0)
    for name, data in deleted.items():
        c = alloc(data, keep_chain=False)
        root += _dirent(_83(name), 0x20, c, len(data), deleted=True)
    if slack_fill and last_off_end:
        end, c = last_off_end
        cl_end = (data_start + (c - 2) * spc) * SECTOR + ((end - (data_start + (c - 2) * spc) * SECTOR) // cluster_size + 1) * cluster_size
        n = min(len(slack_fill), cl_end - end)
        img[end:end + n] = slack_fill[:n]
    rd_off = (reserved + nfats * fat_secs) * SECTOR
    img[rd_off:rd_off + len(root)] = root
    fat_bytes = b"".join(struct.pack("<H", v) for v in fat)[:fat_secs * SECTOR]
    for i in range(nfats):
        o = (reserved + i * fat_secs) * SECTOR
        img[o:o + len(fat_bytes)] = fat_bytes
    return bytes(img)


def build_mbr_disk(volumes: list[tuple[int, bytes]], lost_volume: bytes | None = None, start_lba: int = 2048) -> bytes:
    """MBR disk with the given (type, volume_bytes) partitions. A ``lost_volume`` is written into
    unpartitioned space after the last partition without a table entry (a deleted partition)."""
    parts, lba = [], start_lba
    for ptype, vol in volumes:
        n = len(vol) // SECTOR
        parts.append((ptype, lba, n, vol))
        lba += n + 2048
    lost_lba = lba if lost_volume is not None else None
    end = lba + (len(lost_volume) // SECTOR + 2048 if lost_volume else 0)
    disk = bytearray(end * SECTOR)
    mbr = bytearray(SECTOR)
    mbr[0:4] = b"\xfa\x33\xc0\x8e"  # token boot code bytes
    struct.pack_into("<I", mbr, 440, 0xDF7A11CE)
    for i, (ptype, l, n, vol) in enumerate(parts):
        struct.pack_into("<B3sB3sII", mbr, 446 + i * 16, 0x80 if i == 0 else 0, b"\x00\x02\x00", ptype, b"\xfe\xff\xff", l, n)
        disk[l * SECTOR:l * SECTOR + len(vol)] = vol
    mbr[510:512] = b"\x55\xaa"
    disk[0:SECTOR] = mbr
    if lost_volume is not None:
        disk[lost_lba * SECTOR:lost_lba * SECTOR + len(lost_volume)] = lost_volume
    return bytes(disk)


def build_gpt_disk(volumes: list[tuple[str, str, bytes]], start_lba: int = 2048) -> bytes:
    """GPT disk with (type_guid, name, volume_bytes) partitions, valid CRCs and backup header."""
    lba = start_lba
    layout = []
    for tg, name, vol in volumes:
        n = len(vol) // SECTOR
        layout.append((tg, name, lba, lba + n - 1, vol))
        lba += n
    last_usable = lba + 2048
    total = last_usable + 34
    disk = bytearray(total * SECTOR)
    pm = bytearray(SECTOR)
    struct.pack_into("<B3sB3sII", pm, 446, 0, b"\x00\x02\x00", 0xEE, b"\xff\xff\xff", 1, min(total - 1, 0xFFFFFFFF))
    pm[510:512] = b"\x55\xaa"
    disk[0:SECTOR] = pm
    entries = bytearray(128 * 128)
    for i, (tg, name, first, last, vol) in enumerate(layout):
        e = uuid.UUID(tg).bytes_le + uuid.UUID(int=0x1000 + i).bytes_le + struct.pack("<QQQ", first, last, 0) + name.encode("utf-16le")[:72].ljust(72, b"\x00")
        entries[i * 128:(i + 1) * 128] = e
        disk[first * SECTOR:first * SECTOR + len(vol)] = vol
    ecrc = binascii.crc32(entries) & 0xFFFFFFFF

    def header(cur, backup, entries_lba):
        h = bytearray(92)
        h[0:8] = b"EFI PART"
        struct.pack_into("<IIIIQQQQ16sQIII", h, 8, 0x00010000, 92, 0, 0, cur, backup, 34, last_usable,
                         uuid.UUID("0badc0de-0000-4000-8000-00000000d15c").bytes_le, entries_lba, 128, 128, ecrc)
        struct.pack_into("<I", h, 16, binascii.crc32(h) & 0xFFFFFFFF)
        return bytes(h)

    disk[SECTOR:SECTOR + 92] = header(1, total - 1, 2)
    disk[2 * SECTOR:2 * SECTOR + len(entries)] = entries
    bk_entries = total - 33
    disk[bk_entries * SECTOR:bk_entries * SECTOR + len(entries)] = entries
    disk[(total - 1) * SECTOR:(total - 1) * SECTOR + 92] = header(total - 1, 1, bk_entries)
    return bytes(disk)


def demo_disk() -> bytes:
    """The disk used by the demo case and tests: MBR, one FAT16 partition with an allocated
    JPEG/PDF/text, a subdirectory, a deleted file and slack residue, plus a lost FAT16 volume."""
    from dft.utils.synthetic_files import make_jpeg, make_pdf
    vol = build_fat16({"README.TXT": b"Quarterly report draft. Contact: payroll-update@secure-hr-portal.xyz\r\n",
                       "PHOTO.JPG": make_jpeg(),
                       "REPORT.PDF": make_pdf()},
                      deleted={"SECRET.TXT": b"wire transfer to IBAN DE00 0000 - delete after reading. C2 at 203.0.113.66\r\n" * 4,
                                "OLDPIC.JPG": make_jpeg(color=(30, 160, 60), software="GIMP 2.10")},
                      subdir={"NOTES.TXT": b"meeting moved to friday\r\n"},
                      hidden_sectors=2048, slack_fill=b"RESIDUAL-SLACK-DATA:password_hint=bluebird ")
    lost = build_fat16({"LOST.TXT": b"this volume was removed from the partition table\r\n"}, label="LOSTVOL", hidden_sectors=0)
    return build_mbr_disk([(0x06, vol)], lost_volume=lost)
