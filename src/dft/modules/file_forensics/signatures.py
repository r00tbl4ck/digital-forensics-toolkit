"""File signature (magic byte) database and identification.

Each signature: (name, extensions, mime, category, offset, magic, footer, max_carve_size)
``footer`` and ``max_carve_size`` are used by the carving engine.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Signature:
    name: str
    extensions: tuple
    mime: str
    category: str
    offset: int
    magic: bytes
    footer: bytes | None = None
    max_size: int = 20 * 1024 * 1024
    carvable: bool = True
    extra: tuple = field(default_factory=tuple)


SIGNATURES: list[Signature] = [
    Signature("JPEG image", ("jpg", "jpeg", "jfif", "jpe"), "image/jpeg", "image", 0, b"\xff\xd8\xff", b"\xff\xd9", 30 << 20),
    Signature("PNG image", ("png",), "image/png", "image", 0, b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82", 50 << 20),
    Signature("GIF image", ("gif",), "image/gif", "image", 0, b"GIF8", b"\x00\x3b", 20 << 20),
    Signature("BMP image", ("bmp", "dib"), "image/bmp", "image", 0, b"BM", None, 50 << 20, False),
    Signature("TIFF image (LE)", ("tif", "tiff", "dng", "nef", "cr2", "arw"), "image/tiff", "image", 0, b"II*\x00", None, 100 << 20, False),
    Signature("TIFF image (BE)", ("tif", "tiff"), "image/tiff", "image", 0, b"MM\x00*", None, 100 << 20, False),
    Signature("WebP image", ("webp",), "image/webp", "image", 8, b"WEBP", None, 30 << 20, False),
    Signature("ICO icon", ("ico",), "image/x-icon", "image", 0, b"\x00\x00\x01\x00", None, 1 << 20, False),
    Signature("HEIC/HEIF image", ("heic", "heif"), "image/heic", "image", 4, b"ftypheic", None, 50 << 20, False),
    Signature("PDF document", ("pdf",), "application/pdf", "document", 0, b"%PDF-", b"%%EOF", 100 << 20),
    Signature("ZIP archive / OOXML / ODF", ("zip", "docx", "xlsx", "pptx", "odt", "ods", "odp", "jar", "apk", "epub", "xpi", "kmz"),
              "application/zip", "archive", 0, b"PK\x03\x04", b"PK\x05\x06", 200 << 20),
    Signature("OLE2 compound file (DOC/XLS/PPT/MSI)", ("doc", "xls", "ppt", "msi", "msg", "pub", "vsd"),
              "application/x-ole-storage", "document", 0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", None, 100 << 20, False),
    Signature("RTF document", ("rtf",), "application/rtf", "document", 0, b"{\\rtf", None, 50 << 20, False),
    Signature("Windows PE executable", ("exe", "dll", "sys", "scr", "cpl", "ocx", "efi", "drv", "com"),
              "application/vnd.microsoft.portable-executable", "executable", 0, b"MZ", None, 50 << 20),
    Signature("ELF executable", ("elf", "so", "o", "ko", "bin", ""), "application/x-elf", "executable", 0, b"\x7fELF", None, 100 << 20, False),
    Signature("Mach-O executable (64-bit)", ("macho", "dylib", ""), "application/x-mach-binary", "executable", 0, b"\xcf\xfa\xed\xfe", None, 100 << 20, False),
    Signature("Mach-O executable (32-bit)", ("macho", "dylib", ""), "application/x-mach-binary", "executable", 0, b"\xce\xfa\xed\xfe", None, 100 << 20, False),
    Signature("Mach-O universal binary", ("macho", ""), "application/x-mach-binary", "executable", 0, b"\xca\xfe\xba\xbe", None, 100 << 20, False),
    Signature("Java class", ("class",), "application/java-vm", "executable", 0, b"\xca\xfe\xba\xbe", None, 10 << 20, False),
    Signature("Android DEX", ("dex",), "application/x-dex", "executable", 0, b"dex\n", None, 50 << 20, False),
    Signature("Shell script", ("sh", "bash", ""), "text/x-shellscript", "script", 0, b"#!/", None, 1 << 20, False),
    Signature("Windows shortcut (LNK)", ("lnk",), "application/x-ms-shortcut", "windows_artifact", 0,
              b"\x4c\x00\x00\x00\x01\x14\x02\x00", None, 1 << 20, False),
    Signature("Windows Event Log (EVTX)", ("evtx",), "application/x-evtx", "log", 0, b"ElfFile\x00", None, 200 << 20, False),
    Signature("Windows Registry hive", ("dat", "hve", ""), "application/x-ms-registry", "windows_artifact", 0, b"regf", None, 500 << 20, False),
    Signature("Windows Prefetch (uncompressed)", ("pf",), "application/x-ms-prefetch", "windows_artifact", 4, b"SCCA", None, 1 << 20, False),
    Signature("Windows Prefetch (MAM compressed)", ("pf",), "application/x-ms-prefetch", "windows_artifact", 0, b"MAM\x04", None, 1 << 20, False),
    Signature("Recycle Bin $I record", ("",), "application/x-recycle-info", "windows_artifact", 0, b"\x02\x00\x00\x00\x00\x00\x00\x00", None, 4096, False),
    Signature("SQLite database", ("sqlite", "db", "sqlite3", "sqlitedb", ""), "application/vnd.sqlite3", "database", 0,
              b"SQLite format 3\x00", None, 500 << 20, False),
    Signature("PCAP capture (LE)", ("pcap", "cap"), "application/vnd.tcpdump.pcap", "network", 0, b"\xd4\xc3\xb2\xa1", None, 0, False),
    Signature("PCAP capture (BE)", ("pcap", "cap"), "application/vnd.tcpdump.pcap", "network", 0, b"\xa1\xb2\xc3\xd4", None, 0, False),
    Signature("PCAP capture (ns, LE)", ("pcap",), "application/vnd.tcpdump.pcap", "network", 0, b"\x4d\x3c\xb2\xa1", None, 0, False),
    Signature("PCAPNG capture", ("pcapng",), "application/x-pcapng", "network", 0, b"\x0a\x0d\x0d\x0a", None, 0, False),
    Signature("EWF/E01 forensic image", ("e01", "ex01", "s01"), "application/x-ewf", "disk_image", 0, b"EVF\x09\x0d\x0a\xff\x00", None, 0, False),
    Signature("EWF2/Ex01 forensic image", ("ex01",), "application/x-ewf2", "disk_image", 0, b"EVF2\r\n\x81\x00", None, 0, False),
    Signature("VMware VMDK (sparse)", ("vmdk",), "application/x-vmdk", "disk_image", 0, b"KDMV", None, 0, False),
    Signature("VirtualBox VDI", ("vdi",), "application/x-vdi", "disk_image", 64, b"\x7f\x10\xda\xbe", None, 0, False),
    Signature("QEMU QCOW2", ("qcow2", "qcow"), "application/x-qcow2", "disk_image", 0, b"QFI\xfb", None, 0, False),
    Signature("Microsoft VHDX", ("vhdx",), "application/x-vhdx", "disk_image", 0, b"vhdxfile", None, 0, False),
    Signature("ISO 9660 image", ("iso",), "application/x-iso9660-image", "disk_image", 0x8001, b"CD001", None, 0, False),
    Signature("LiME memory dump", ("lime", "mem"), "application/x-lime", "memory", 0, b"EMiL", None, 0, False),
    Signature("Windows crash dump (32-bit)", ("dmp",), "application/x-dmp", "memory", 0, b"PAGEDUMP", None, 0, False),
    Signature("Windows crash dump (64-bit)", ("dmp",), "application/x-dmp", "memory", 0, b"PAGEDU64", None, 0, False),
    Signature("Windows hibernation file", ("sys",), "application/x-hiberfil", "memory", 0, b"HIBR", None, 0, False),
    Signature("Windows hibernation file (Win8+)", ("sys",), "application/x-hiberfil", "memory", 0, b"hibr", None, 0, False),
    Signature("Android backup (.ab)", ("ab",), "application/x-android-backup", "mobile", 0, b"ANDROID BACKUP\n", None, 0, False),
    Signature("Apple binary plist", ("plist",), "application/x-bplist", "mobile", 0, b"bplist00", None, 10 << 20, False),
    Signature("Firefox mozLz4", ("jsonlz4", "mozlz4", "baklz4"), "application/x-mozlz4", "browser", 0, b"mozLz40\x00", None, 0, False),
    Signature("systemd journal", ("journal",), "application/x-systemd-journal", "log", 0, b"LPKSHHRH", None, 0, False),
    Signature("GZIP archive", ("gz", "tgz"), "application/gzip", "archive", 0, b"\x1f\x8b\x08", None, 200 << 20, False),
    Signature("BZIP2 archive", ("bz2", "tbz2"), "application/x-bzip2", "archive", 0, b"BZh", None, 200 << 20, False),
    Signature("XZ archive", ("xz", "txz"), "application/x-xz", "archive", 0, b"\xfd7zXZ\x00", None, 200 << 20, False),
    Signature("7-Zip archive", ("7z",), "application/x-7z-compressed", "archive", 0, b"7z\xbc\xaf\x27\x1c", None, 200 << 20, False),
    Signature("RAR archive", ("rar",), "application/vnd.rar", "archive", 0, b"Rar!\x1a\x07", None, 200 << 20, False),
    Signature("TAR archive", ("tar",), "application/x-tar", "archive", 257, b"ustar", None, 0, False),
    Signature("CAB archive", ("cab",), "application/vnd.ms-cab-compressed", "archive", 0, b"MSCF", None, 0, False),
    Signature("MP4/ISO media", ("mp4", "m4v", "m4a", "mov", "3gp"), "video/mp4", "media", 4, b"ftyp", None, 2 << 30),
    Signature("AVI video", ("avi",), "video/x-msvideo", "media", 8, b"AVI ", None, 2 << 30, False),
    Signature("WAV audio", ("wav",), "audio/wav", "media", 8, b"WAVE", None, 500 << 20, False),
    Signature("MP3 audio (ID3)", ("mp3",), "audio/mpeg", "media", 0, b"ID3", None, 50 << 20, False),
    Signature("Matroska/WebM", ("mkv", "webm"), "video/x-matroska", "media", 0, b"\x1a\x45\xdf\xa3", None, 2 << 30, False),
    Signature("Ogg container", ("ogg", "oga", "ogv"), "audio/ogg", "media", 0, b"OggS", None, 200 << 20, False),
    Signature("FLAC audio", ("flac",), "audio/flac", "media", 0, b"fLaC", None, 200 << 20, False),
    Signature("XML document", ("xml", "svg", "plist", "xaml"), "application/xml", "text", 0, b"<?xml", None, 0, False),
    Signature("HTML document", ("html", "htm"), "text/html", "text", 0, b"<!DOCTYPE html", None, 0, False),
    Signature("PostScript", ("ps", "eps"), "application/postscript", "document", 0, b"%!PS", None, 0, False),
    Signature("Windows MBR / boot sector", ("img", "dd", "raw", "bin"), "application/x-raw-disk-image", "disk_image", 510, b"\x55\xaa", None, 0, False),
    Signature("KeePass database", ("kdbx",), "application/x-keepass", "credential_store", 0, b"\x03\xd9\xa2\x9a", None, 0, False),
    Signature("PGP/GPG armored", ("asc", "gpg"), "application/pgp", "crypto", 0, b"-----BEGIN PGP", None, 0, False),
    Signature("PEM certificate/key", ("pem", "crt", "key"), "application/x-pem-file", "crypto", 0, b"-----BEGIN ", None, 0, False),
    Signature("LUKS encrypted volume", ("luks", "img"), "application/x-luks", "crypto", 0, b"LUKS\xba\xbe", None, 0, False),
]


def identify_bytes(head: bytes, length: int | None = None) -> list[Signature]:
    """Return all signatures matching ``head`` (more specific first)."""
    out = []
    for s in SIGNATURES:
        end = s.offset + len(s.magic)
        if len(head) >= end and head[s.offset:end] == s.magic:
            out.append(s)
    # MBR signature is weak; keep it last
    out.sort(key=lambda s: (s.name.startswith("Windows MBR"), -len(s.magic)))
    # MZ alone is weak: require PE header for strong match
    if out and out[0].name == "Windows PE executable" and len(head) >= 0x40:
        pe_off = int.from_bytes(head[0x3C:0x40], "little")
        if not (pe_off + 4 <= len(head) and head[pe_off:pe_off + 4] == b"PE\x00\x00") and pe_off + 4 <= len(head):
            out = out[1:] + [out[0]]
    return out


def refine_zip(path_or_names, names: list[str] | None = None) -> str | None:
    """Distinguish OOXML / ODF / JAR / APK containers by member names."""
    n = set(names or [])
    if "[Content_Types].xml" in n:
        if any(x.startswith("word/") for x in n):
            return "docx"
        if any(x.startswith("xl/") for x in n):
            return "xlsx"
        if any(x.startswith("ppt/") for x in n):
            return "pptx"
        return "ooxml"
    if "mimetype" in n:
        return "odf"
    if "AndroidManifest.xml" in n:
        return "apk"
    if "META-INF/MANIFEST.MF" in n:
        return "jar"
    return None


def looks_like_text(data: bytes) -> bool:
    if not data:
        return False
    if b"\x00" in data[:4096]:
        # UTF-16 text has many NULs; check BOM
        return data[:2] in (b"\xff\xfe", b"\xfe\xff")
    try:
        data[:4096].decode("utf-8")
        return True
    except UnicodeDecodeError as e:
        return e.start > 4000  # truncated multibyte at the edge
