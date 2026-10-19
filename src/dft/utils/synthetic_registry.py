"""Minimal Windows registry hive (regf) writer for synthetic test evidence.

Produces a structurally valid hive (base block with checksum, one or more
hbins, nk/vk/lf/value-list/data cells) that real parsers such as regipy
can read. Only what DFT's tests need is supported: REG_SZ, REG_DWORD,
REG_BINARY and REG_QWORD values, ASCII key/value names.
"""
from __future__ import annotations

import struct

REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_QWORD = 1, 2, 3, 4, 11
FILETIME = 0x01DA75F3A1B2C3D4


class _Key:
    def __init__(self, name):
        self.name = name
        self.subkeys: dict[str, _Key] = {}
        self.values: list[tuple[str, int, bytes]] = []
        self.timestamp = FILETIME


def _encode(value, vtype):
    if vtype in (REG_SZ, REG_EXPAND_SZ):
        return (str(value) + "\x00").encode("utf-16le")
    if vtype == REG_DWORD:
        return struct.pack("<I", value)
    if vtype == REG_QWORD:
        return struct.pack("<Q", value)
    return bytes(value)


class HiveBuilder:
    def __init__(self, root_name="ROOT"):
        self.root = _Key(root_name)

    def key(self, path: str) -> _Key:
        k = self.root
        for part in [p for p in path.strip("\\").split("\\") if p]:
            k = k.subkeys.setdefault(part.lower(), _Key(part)) if part.lower() not in k.subkeys else k.subkeys[part.lower()]
        return k

    def set(self, path: str, name: str, value, vtype=REG_SZ, timestamp: int | None = None):
        k = self.key(path)
        k.values.append((name, vtype, _encode(value, vtype)))
        if timestamp:
            k.timestamp = timestamp
        return self

    # ------------------------------------------------------------ serialization
    def build(self, file_name="SYNTHETIC") -> bytes:
        cells = bytearray()

        def alloc(payload: bytes) -> int:
            size = (len(payload) + 4 + 7) // 8 * 8
            off = len(cells) + 32  # offset relative to first hbin start (hbin header is 32 bytes)
            cells.extend(struct.pack("<i", -size) + payload + b"\x00" * (size - 4 - len(payload)))
            return off

        def write_key(k: _Key, parent_off: int, is_root=False) -> int:
            # reserve the nk cell first so the parent offset is known for children
            name = k.name.encode("ascii")
            nk_len = 76 + len(name)
            nk_off = alloc(b"\x00" * nk_len)
            sub_offs = [write_key(s, nk_off) for s in sorted(k.subkeys.values(), key=lambda x: x.name.upper())]
            subs_sorted = sorted(k.subkeys.values(), key=lambda x: x.name.upper())
            lf = 0xFFFFFFFF
            if sub_offs:
                entries = b"".join(struct.pack("<I", o) + s.name.encode("ascii")[:4].ljust(4, b"\x00") for o, s in zip(sub_offs, subs_sorted))
                lf = alloc(b"lf" + struct.pack("<H", len(sub_offs)) + entries)
            vlist = 0xFFFFFFFF
            if k.values:
                voffs = []
                for vname, vtype, data in k.values:
                    nb = vname.encode("ascii")
                    if len(data) <= 4:
                        dsize = len(data) | 0x80000000
                        doff = struct.unpack("<I", data.ljust(4, b"\x00"))[0]
                    else:
                        dsize = len(data)
                        doff = alloc(data)
                    voffs.append(alloc(b"vk" + struct.pack("<HIIIHH", len(nb), dsize, doff, vtype, 1 if nb else 0, 0) + nb))
                vlist = alloc(b"".join(struct.pack("<I", o) for o in voffs))
            flags = 0x20 | (0x2C if is_root else 0)
            max_sub = max((len(s.name) * 2 for s in k.subkeys.values()), default=0)
            max_vn = max((len(v[0]) * 2 for v in k.values), default=0)
            max_vd = max((len(v[2]) for v in k.values), default=0)
            nk = (b"nk" + struct.pack("<HQIIIIIIIIIIIIIIIHH", flags, k.timestamp, 0, parent_off, len(sub_offs), 0, lf, 0xFFFFFFFF,
                                      len(k.values), vlist, 0xFFFFFFFF, 0xFFFFFFFF, max_sub, 0, max_vn, max_vd, 0, len(name), 0) + name)
            assert len(nk) == nk_len
            p = nk_off - 32 + 4
            cells[p:p + nk_len] = nk
            return nk_off

        root_off = write_key(self.root, 0xFFFFFFFF, is_root=True)
        hbin_size = (len(cells) + 32 + 4095) // 4096 * 4096
        free = hbin_size - 32 - len(cells)
        if free:
            cells.extend(struct.pack("<i", free) + b"\x00" * (free - 4))
        hbin = b"hbin" + struct.pack("<IIII", 0, hbin_size, 0, 0) + struct.pack("<QI", FILETIME, 0) + bytes(cells)
        base = bytearray(4096)
        struct.pack_into("<4sIIQIIIIIII", base, 0, b"regf", 1, 1, FILETIME, 1, 5, 0, 1, root_off - 32, hbin_size, 1)
        base[48:48 + 64] = file_name.encode("utf-16le")[:64].ljust(64, b"\x00")
        chk = 0
        for i in range(0, 508, 4):
            chk ^= struct.unpack_from("<I", base, i)[0]
        struct.pack_into("<I", base, 508, chk)
        return bytes(base) + hbin


def demo_ntuser() -> bytes:
    import codecs
    h = HiveBuilder("ROOT")
    run = r"Software\Microsoft\Windows\CurrentVersion\Run"
    h.set(run, "OneDrive", r'"C:\Users\victim\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background')
    h.set(run, "WinUpdateHelper", r"powershell.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=")
    ua = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count"
    data = bytearray(72)
    struct.pack_into("<IIII", data, 0, 0, 7, 3, 120000)
    struct.pack_into("<Q", data, 60, 0x01DA9F00AABBCCDD)
    h.set(ua, codecs.encode(r"C:\Users\victim\AppData\Local\Temp\invoice.exe", "rot13"), bytes(data), REG_BINARY)
    h.set(r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs", "0", "payroll_2024.xlsx\x00".encode("utf-16le") + b"\x00" * 20, REG_BINARY)
    h.set(r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths", "url1", r"\\198.51.100.23\share")
    h.set(r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU", "a", r"cmd /c whoami /all\1")
    return h.build("NTUSER.DAT")


def demo_system() -> bytes:
    h = HiveBuilder("ROOT")
    h.set("Select", "Current", 1, REG_DWORD)
    cs = "ControlSet001"
    h.set(cs + r"\Control\ComputerName\ComputerName", "ComputerName", "DESKTOP-7H3X9Q")
    h.set(cs + r"\Control\TimeZoneInformation", "TimeZoneKeyName", "W. Europe Standard Time")
    h.set(cs + r"\Control\TimeZoneInformation", "Bias", 0xFFFFFFC4, REG_DWORD)
    h.set(cs + r"\Control\Windows", "ShutdownTime", struct.pack("<Q", 0x01DAA1B2C3D4E5F6), REG_BINARY)
    h.set(cs + r"\Enum\USBSTOR\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\4C530001230920115123&0", "FriendlyName", "SanDisk Cruzer Blade USB Device")
    h.set(cs + r"\Services\updsvc", "ImagePath", r"C:\Users\Public\updsvc.exe")
    h.set(cs + r"\Services\updsvc", "Start", 2, REG_DWORD)
    h.set(cs + r"\Services\Tcpip\Parameters\Interfaces\{1A2B}", "DhcpIPAddress", "10.0.0.23")
    # ShimCache (Windows 10 format)
    entries = b""
    for path in (r"C:\Users\victim\AppData\Local\Temp\invoice.exe", r"C:\Windows\System32\cmd.exe"):
        p = path.encode("utf-16le")
        body = struct.pack("<H", len(p)) + p + struct.pack("<QI", 0x01DA75F3A1B2C3D4, 0)
        entries += b"10ts" + struct.pack("<II", 0, len(body)) + body
    h.set(cs + r"\Control\Session Manager\AppCompatCache", "AppCompatCache", struct.pack("<I", 0x34) + b"\x00" * 0x30 + entries, REG_BINARY)
    return h.build("SYSTEM")
