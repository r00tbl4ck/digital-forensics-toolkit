"""Partition table analysis (MBR, EBR chains, GPT) and hidden/deleted partition detection."""
from __future__ import annotations

import binascii
import struct
import uuid

SECTOR = 512

MBR_TYPES = {
    0x00: "Empty", 0x01: "FAT12", 0x04: "FAT16 <32M", 0x05: "Extended (CHS)", 0x06: "FAT16", 0x07: "NTFS/exFAT/HPFS",
    0x0B: "FAT32 (CHS)", 0x0C: "FAT32 (LBA)", 0x0E: "FAT16 (LBA)", 0x0F: "Extended (LBA)", 0x11: "Hidden FAT12",
    0x12: "Recovery/diagnostic", 0x14: "Hidden FAT16 <32M", 0x16: "Hidden FAT16", 0x17: "Hidden NTFS", 0x1B: "Hidden FAT32",
    0x1C: "Hidden FAT32 (LBA)", 0x1E: "Hidden FAT16 (LBA)", 0x27: "Windows RE (hidden NTFS)", 0x42: "Windows dynamic disk",
    0x82: "Linux swap", 0x83: "Linux", 0x85: "Linux extended", 0x8E: "Linux LVM", 0xA5: "FreeBSD", 0xA6: "OpenBSD",
    0xA8: "Apple UFS", 0xAF: "Apple HFS+", 0xEE: "GPT protective", 0xEF: "EFI System (FAT)", 0xFD: "Linux RAID",
}
HIDDEN_TYPES = {0x11, 0x14, 0x16, 0x17, 0x1B, 0x1C, 0x1E, 0x27}

GPT_TYPES = {
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI System",
    "e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft Reserved",
    "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Microsoft Basic Data",
    "de94bba4-06d1-4d40-a16a-bfd50179d6ac": "Windows Recovery",
    "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3": "LDM metadata",
    "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux filesystem",
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux swap",
    "e6d6d379-f507-44c2-a23c-238f2a3df928": "Linux LVM",
    "a19d880f-05fc-4d3b-a006-743f0f84911e": "Linux RAID",
    "4f68bce3-e8cd-4db1-96e7-fbcaf984b709": "Linux root (x86-64)",
    "933ac7e1-2eb4-4f13-b844-0e14e2aef915": "Linux /home",
    "21686148-6449-6e6f-744e-656564454649": "BIOS boot",
    "48465300-0000-11aa-aa11-00306543ecac": "Apple HFS+",
    "7c3457ef-0000-11aa-aa11-00306543ecac": "Apple APFS",
    "516e7cb4-6ecf-11d6-8ff8-00022d09712b": "FreeBSD data",
    "ca7d7ccb-63ed-4c53-861c-1742536059cc": "LUKS encrypted",
}


def identify_fs(boot: bytes, ext_sb: bytes | None = None) -> str | None:
    """Identify a file system from its first sectors (boot sector + ext superblock at +1024)."""
    if len(boot) < 512:
        return None
    if boot[3:11] == b"NTFS    ":
        return "NTFS"
    if boot[3:11] == b"EXFAT   ":
        return "exFAT"
    if boot[0x52:0x5A] == b"FAT32   ":
        return "FAT32"
    if boot[0x36:0x3E] in (b"FAT16   ", b"FAT12   ", b"FAT     "):
        return boot[0x36:0x3B].decode().strip() or "FAT"
    if boot[3:11] == b"-FVE-FS-":
        return "BitLocker"
    if boot[:6] == b"LUKS\xba\xbe":
        return "LUKS"
    if ext_sb and len(ext_sb) >= 0x68 and ext_sb[0x38:0x3A] == b"\x53\xef":
        compat, incompat = struct.unpack("<II", ext_sb[0x5C:0x64])
        if incompat & 0x40 or incompat & 0x80:  # extents / 64bit
            return "ext4"
        if compat & 0x4:  # has_journal
            return "ext3"
        return "ext2"
    if boot[0x400:0x402] in (b"H+", b"HX") if len(boot) > 0x402 else False:
        return "HFS+"
    if boot[:4] == b"XFSB":
        return "XFS"
    if boot[0x20:0x24] == b"NXSB":
        return "APFS"
    if len(boot) >= 0x10048 and boot[0x10040:0x10048] == b"_BHRfS_M":
        return "Btrfs"
    return None


def _chs(b: bytes) -> str:
    head, sec, cyl = b[0], b[1] & 0x3F, ((b[1] & 0xC0) << 2) | b[2]
    return f"{cyl}/{head}/{sec}"


def parse_mbr(read, sector=SECTOR) -> dict:
    mbr = read(0, sector)
    res = {"present": len(mbr) >= 512 and mbr[510:512] == b"\x55\xaa", "partitions": [], "disk_signature": None}
    if not res["present"]:
        return res
    res["disk_signature"] = f"{struct.unpack('<I', mbr[440:444])[0]:08x}"
    res["boot_code_sha256"] = __import__("hashlib").sha256(mbr[:440]).hexdigest()
    res["boot_code_empty"] = not any(mbr[:440])
    for i in range(4):
        e = mbr[446 + i * 16: 446 + (i + 1) * 16]
        status, ptype = e[0], e[4]
        lba, count = struct.unpack("<II", e[8:16])
        if ptype == 0 and lba == 0 and count == 0:
            continue
        p = {"slot": i, "scheme": "MBR", "bootable": status == 0x80, "type_id": f"0x{ptype:02x}",
             "type": MBR_TYPES.get(ptype, "Unknown"), "start_lba": lba, "sectors": count,
             "start": lba * sector, "length": count * sector, "chs_start": _chs(e[1:4]), "chs_end": _chs(e[5:8]),
             "hidden_type": ptype in HIDDEN_TYPES, "status_valid": status in (0, 0x80)}
        res["partitions"].append(p)
        if ptype in (0x05, 0x0F, 0x85):
            res["partitions"] += _parse_ebr(read, lba, sector)
    return res


def _parse_ebr(read, ext_base, sector):
    out, cur, seen = [], ext_base, set()
    n = 0
    while cur and cur not in seen and n < 128:
        seen.add(cur)
        ebr = read(cur * sector, sector)
        if len(ebr) < 512 or ebr[510:512] != b"\x55\xaa":
            break
        e1, e2 = ebr[446:462], ebr[462:478]
        t1 = e1[4]
        l1, c1 = struct.unpack("<II", e1[8:16])
        if t1:
            out.append({"slot": f"L{n}", "scheme": "MBR-logical", "bootable": e1[0] == 0x80, "type_id": f"0x{t1:02x}",
                        "type": MBR_TYPES.get(t1, "Unknown"), "start_lba": cur + l1, "sectors": c1,
                        "start": (cur + l1) * sector, "length": c1 * sector, "hidden_type": t1 in HIDDEN_TYPES})
        l2 = struct.unpack("<I", e2[8:12])[0]
        cur = ext_base + l2 if e2[4] else 0
        n += 1
    return out


def parse_gpt(read, sector=SECTOR) -> dict:
    hdr = read(sector, 92)
    res = {"present": hdr[:8] == b"EFI PART", "partitions": []}
    if not res["present"]:
        return res
    (rev, hsize, hcrc, _, cur_lba, backup_lba, first_use, last_use) = struct.unpack("<IIIIQQQQ", hdr[8:56])
    guid = str(uuid.UUID(bytes_le=hdr[56:72]))
    entries_lba, n_entries, entry_size, entries_crc = struct.unpack("<QIII", hdr[72:92])
    full = bytearray(read(sector, hsize))
    full[16:20] = b"\x00\x00\x00\x00"
    res.update(revision=f"{rev >> 16}.{rev & 0xFFFF}", disk_guid=guid, header_crc_ok=(binascii.crc32(bytes(full)) & 0xFFFFFFFF) == hcrc,
               current_lba=cur_lba, backup_lba=backup_lba, first_usable_lba=first_use, last_usable_lba=last_use,
               entries=n_entries)
    n_entries = min(n_entries, 1024)
    raw = read(entries_lba * sector, n_entries * entry_size)
    res["entries_crc_ok"] = (binascii.crc32(raw) & 0xFFFFFFFF) == entries_crc
    for i in range(n_entries):
        e = raw[i * entry_size:(i + 1) * entry_size]
        if len(e) < 128 or not any(e[:16]):
            continue
        tguid = str(uuid.UUID(bytes_le=e[:16]))
        first, last, attrs = struct.unpack("<QQQ", e[32:56])
        name = e[56:128].decode("utf-16le", "replace").rstrip("\x00")
        res["partitions"].append({"slot": i, "scheme": "GPT", "type_guid": tguid, "type": GPT_TYPES.get(tguid, "Unknown"),
                                  "unique_guid": str(uuid.UUID(bytes_le=e[16:32])), "name": name, "start_lba": first,
                                  "sectors": last - first + 1, "start": first * sector, "length": (last - first + 1) * sector,
                                  "attributes": f"0x{attrs:016x}", "hidden_type": bool(attrs & (1 << 62)),
                                  "required": bool(attrs & 1)})
    # Compare with backup header at end of disk
    bk = read(backup_lba * sector, 92)
    res["backup_header_present"] = bk[:8] == b"EFI PART"
    return res


def unallocated_gaps(partitions: list[dict], disk_size: int, sector=SECTOR, min_size=1024 * 1024) -> list[dict]:
    used = sorted((p["start"], p["start"] + p["length"]) for p in partitions
                  if not p["type"].startswith("Extended") and p["type"] != "GPT protective" and p["length"] > 0)
    gaps, cur = [], sector  # skip MBR sector
    for s, e in used:
        if s - cur >= min_size:
            gaps.append({"start": cur, "end": s, "length": s - cur})
        cur = max(cur, e)
    if disk_size - cur >= min_size:
        gaps.append({"start": cur, "end": disk_size, "length": disk_size - cur})
    return gaps


def scan_for_lost_partitions(read, gaps: list[dict], sector=SECTOR, step_sectors=2048, max_probes=200000) -> list[dict]:
    """Probe aligned sectors in unpartitioned gaps for file-system boot records (deleted/lost partitions)."""
    found, probes = [], 0
    for g in gaps:
        off = (g["start"] + step_sectors * sector - 1) // (step_sectors * sector) * (step_sectors * sector)
        candidates = [g["start"]] + list(range(off, g["end"], step_sectors * sector))
        for pos in candidates:
            if probes > max_probes:
                return found
            probes += 1
            boot = read(pos, 2048)
            fs = identify_fs(boot, boot[1024:2048])
            if fs:
                info = {"offset": pos, "start_lba": pos // sector, "filesystem": fs}
                if fs == "NTFS":
                    info["declared_sectors"] = struct.unpack("<Q", boot[0x28:0x30])[0]
                elif fs.startswith("FAT"):
                    tot16, = struct.unpack("<H", boot[0x13:0x15])
                    tot32, = struct.unpack("<I", boot[0x20:0x24])
                    info["declared_sectors"] = tot16 or tot32
                elif fs.startswith("ext"):
                    sb = boot[1024:2048]
                    blocks, = struct.unpack("<I", sb[4:8])
                    log_bs, = struct.unpack("<I", sb[24:28])
                    info["declared_sectors"] = blocks * (1024 << log_bs) // sector
                found.append(info)
    return found
