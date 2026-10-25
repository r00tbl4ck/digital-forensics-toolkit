"""Synthetic file builders (images, documents, executables, Windows artifacts).

All content is fabricated for testing and demonstration; values such as
IPs use documentation ranges (RFC 5737 / RFC 3849) where possible.
"""
from __future__ import annotations

import io
import struct
import zipfile


# --------------------------------------------------------------- images
def make_jpeg(width=64, height=48, color=(200, 30, 30), exif=True, software="Adobe Photoshop 25.0 (Windows)",
              gps=(48.8584, 2.2945), quality=92, dt_original="2024:03:14 10:30:20", dt_modified="2024:06:01 18:02:11") -> bytes:
    from PIL import Image, ImageDraw
    img = Image.new("RGB", (width, height), color)
    d = ImageDraw.Draw(img)
    d.rectangle([width // 4, height // 4, width // 2, height // 2], fill=(20, 20, 220))
    d.text((2, 2), "DFT", fill=(255, 255, 255))
    buf = io.BytesIO()
    if exif:
        ex = Image.Exif()
        ex[0x010F] = "SyntheticCam"         # Make
        ex[0x0110] = "SC-1000"              # Model
        if software:
            ex[0x0131] = software           # Software
        ex[0x0132] = dt_modified            # DateTime
        ex[0x013B] = "DFT Test Author"      # Artist
        ifd = ex.get_ifd(0x8769)
        ifd[0x9003] = dt_original           # DateTimeOriginal
        ifd[0x9004] = dt_original
        if gps:
            def dms(v):
                v = abs(v)
                d_ = int(v)
                m = int((v - d_) * 60)
                s = round(((v - d_) * 60 - m) * 60 * 100)
                return ((d_, 1), (m, 1), (s, 100))
            g = ex.get_ifd(0x8825)
            g[1] = "N" if gps[0] >= 0 else "S"
            g[2] = tuple(x[0] / x[1] for x in dms(gps[0]))
            g[3] = "E" if gps[1] >= 0 else "W"
            g[4] = tuple(x[0] / x[1] for x in dms(gps[1]))
        img.save(buf, "JPEG", quality=quality, exif=ex)
    else:
        img.save(buf, "JPEG", quality=quality)
    return buf.getvalue()


def make_png(width=32, height=32, color=(10, 200, 10)) -> bytes:
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (width, height), color).save(buf, "PNG")
    return buf.getvalue()


# ------------------------------------------------------------ documents
def make_pdf(author="J. Doe", creator="Microsoft Word", producer="DFT Synthetic PDF 1.0", with_js=True, with_embedded=True,
             incremental_update=True) -> bytes:
    """Hand-built PDF with Info dict, a URI link, optional OpenAction JavaScript, an embedded file and an incremental update."""
    objs = []

    def add(body: bytes) -> int:
        objs.append(body)
        return len(objs)

    content = b"BT /F1 12 Tf 72 720 Td (Invoice 2024-0042 - see http://invoice-portal.example.net/pay) Tj ET"
    catalog_extra = b""
    font = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    stream = add(b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream")
    annot = add(b"<< /Type /Annot /Subtype /Link /Rect [72 700 300 730] /A << /S /URI /URI (http://invoice-portal.example.net/pay?id=42) >> >>")
    page = add(b"<< /Type /Page /Parent 6 0 R /MediaBox [0 0 612 792] /Contents %d 0 R /Resources << /Font << /F1 %d 0 R >> >> /Annots [%d 0 R] >>"
               % (stream, font, annot))
    js = add(b"<< /S /JavaScript /JS (app.alert('Please enable content');) >>") if with_js else None
    pages_id = len(objs) + 1
    assert pages_id == 6 or True
    pages = add(b"<< /Type /Pages /Kids [%d 0 R] /Count 1 >>" % page)
    if with_embedded:
        payload = b"echo synthetic payload\r\n"
        ef = add(b"<< /Type /EmbeddedFile /Length %d >>\nstream\n" % len(payload) + payload + b"\nendstream")
        fs = add(b"<< /Type /Filespec /F (payload.bat) /EF << /F %d 0 R >> >>" % ef)
        catalog_extra += b" /Names << /EmbeddedFiles << /Names [(payload.bat) %d 0 R] >> >>" % fs
    if js:
        catalog_extra += b" /OpenAction %d 0 R" % js
    catalog = add(b"<< /Type /Catalog /Pages %d 0 R%s >>" % (pages, catalog_extra))
    info = add(b"<< /Author (%s) /Creator (%s) /Producer (%s) /Title (Invoice 2024-0042) /CreationDate (D:20240314103020+01'00') "
               b"/ModDate (D:20240601180211Z) >>" % (author.encode(), creator.encode(), producer.encode()))
    # fix page parent reference
    objs[page - 1] = objs[page - 1].replace(b"/Parent 6 0 R", b"/Parent %d 0 R" % pages)
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for o in offsets:
        out += b"%010d 00000 n \n" % o
    out += b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, catalog, info, xref)
    if incremental_update:
        n = len(objs) + 1
        off = len(out)
        out += b"%d 0 obj\n<< /Author (Mallory) /Creator (%s) /Producer (PDF Editor X 3.1) /ModDate (D:20240702090000Z) >>\nendobj\n" % (n, creator.encode())
        x2 = len(out)
        out += b"xref\n%d 1\n%010d 00000 n \ntrailer\n<< /Size %d /Root %d 0 R /Info %d 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n" % (
            n, off, n + 1, catalog, n, xref, x2)
    return bytes(out)


def make_docx(author="Alice Analyst", last_modified_by="Bob Builder", with_macro=False, comment=True, hidden_text=True) -> bytes:
    buf = io.BytesIO()
    W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="xml" ContentType="application/xml"/><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
        z.writestr("_rels/.rels", '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>')
        z.writestr("docProps/core.xml", '<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                   'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
                   f'<dc:title>Project Falcon budget</dc:title><dc:creator>{author}</dc:creator><cp:lastModifiedBy>{last_modified_by}</cp:lastModifiedBy>'
                   '<cp:revision>7</cp:revision><dcterms:created xsi:type="dcterms:W3CDTF">2024-03-14T09:30:00Z</dcterms:created>'
                   '<dcterms:modified xsi:type="dcterms:W3CDTF">2024-06-01T17:00:00Z</dcterms:modified><cp:lastPrinted>2024-05-30T08:00:00Z</cp:lastPrinted></cp:coreProperties>')
        z.writestr("docProps/app.xml", '<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
                   '<Application>Microsoft Office Word</Application><AppVersion>16.0000</AppVersion><Company>Example Corp</Company><TotalTime>143</TotalTime></Properties>')
        body = '<w:p><w:r><w:t>Budget for Project Falcon. Upload portal: </w:t></w:r><w:hyperlink r:id="rId9"><w:r><w:t>portal</w:t></w:r></w:hyperlink></w:p>'
        if hidden_text:
            body += '<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>HIDDEN: real figure is 4.2M</w:t></w:r></w:p>'
        body += '<w:p><w:ins w:author="Bob Builder" w:date="2024-05-01T10:00:00Z"><w:r><w:t>inserted text</w:t></w:r></w:ins>' \
                '<w:del w:author="Alice Analyst" w:date="2024-05-02T10:00:00Z"><w:r><w:delText>deleted text</w:delText></w:r></w:del></w:p>'
        z.writestr("word/document.xml", f'<?xml version="1.0"?><w:document {W}><w:body>{body}</w:body></w:document>')
        z.writestr("word/_rels/document.xml.rels", '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://files-upload.example.org/falcon" TargetMode="External"/>'
                   '<Relationship Id="rId10" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="http://198.51.100.23/template.dotm" TargetMode="External"/></Relationships>')
        if comment:
            z.writestr("word/comments.xml", f'<?xml version="1.0"?><w:comments {W}><w:comment w:id="0" w:author="Bob Builder" w:date="2024-05-03T12:00:00Z">'
                       '<w:p><w:r><w:t>Remove the real numbers before sending</w:t></w:r></w:p></w:comment></w:comments>')
        if with_macro:
            z.writestr("word/vbaProject.bin", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 504 + b"AutoOpen Shell powershell -enc")
        z.writestr("word/embeddings/oleObject1.bin", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 120)
    return buf.getvalue()


# ----------------------------------------------------------- executables
def make_pe(imports: dict[str, list[str]] | None = None, packed_names=False, timestamp=0x5F5E1000,
            extra_strings: bytes = b"", code_builder=None, data_blob: bytes | None = None) -> bytes:
    """Minimal but valid PE32 (i386) with an import table, .text/.rdata/.data sections."""
    imports = imports or {"KERNEL32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "GetProcAddress", "LoadLibraryA"],
                          "WININET.dll": ["InternetOpenUrlA", "InternetReadFile"],
                          "ADVAPI32.dll": ["RegSetValueExA", "CryptEncrypt"]}
    FA, SA = 0x200, 0x1000           # Windows' loader requires RVAs aligned to SectionAlignment
    names = [b"UPX0", b"UPX1", b".rsrc"] if packed_names else [b".text", b".rdata", b".data"]
    text_rva, rdata_rva, data_rva = 0x1000, 0x2000, 0x3000
    # build import directory in .rdata
    rdata = bytearray(0x400)
    n = len(imports)
    desc_off = 0
    pos = (n + 1) * 20
    dll_entries = []
    iat: dict[str, int] = {}
    for dll, funcs in imports.items():
        ilt_off = pos
        pos += (len(funcs) + 1) * 4
        dll_entries.append((dll, funcs, ilt_off))
    hint_pos = pos
    for i, (dll, funcs, ilt_off) in enumerate(dll_entries):
        thunks = []
        for f in funcs:
            thunks.append(rdata_rva + hint_pos)
            entry = struct.pack("<H", 0) + f.encode() + b"\x00"
            if len(entry) % 2:
                entry += b"\x00"
            rdata[hint_pos:hint_pos + len(entry)] = entry
            hint_pos += len(entry)
        name_off = hint_pos
        rdata[name_off:name_off + len(dll) + 1] = dll.encode() + b"\x00"
        hint_pos += len(dll) + 2
        for j, t in enumerate(thunks):
            struct.pack_into("<I", rdata, ilt_off + j * 4, t)
            iat[funcs[j]] = 0x400000 + rdata_rva + ilt_off + j * 4
        struct.pack_into("<IIIII", rdata, desc_off + i * 20, rdata_rva + ilt_off, 0, 0, rdata_rva + name_off, rdata_rva + ilt_off)
    rdata_size = (hint_pos + FA - 1) // FA * FA
    rdata = rdata[:rdata_size] if rdata_size <= len(rdata) else rdata + b"\x00" * (rdata_size - len(rdata))
    code = code_builder(iat, 0x400000 + data_rva) if code_builder else b"\x55\x89\xe5\x31\xc0\x5d\xc3"
    assert len(code) <= 0x1000
    text = bytearray(code + b"\x90" * ((FA - len(code) % FA) % FA))
    import os as _os
    data = bytearray(data_blob if data_blob is not None else
                     b"http://update-check.example.com/gate.php\x00cmd.exe /c whoami\x00198.51.100.77\x00" + extra_strings)
    if packed_names:
        data += _os.urandom(0x1000)  # high-entropy blob
    data += b"\x00" * ((FA - len(data) % FA) % FA)
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    msg = b"This program cannot be run in DOS mode.\r\n$"
    dos[0x40:0x40 + len(msg)] = msg
    coff = struct.pack("<4sHHIIIHH", b"PE\x00\x00", 0x14C, 3, timestamp, 0, 0, 0xE0, 0x0103)  # relocs stripped: fixed base
    sizes = [len(text), len(rdata), len(data)]
    image_size = data_rva + ((len(data) + SA - 1) // SA) * SA
    opt = bytearray(0xE0)
    struct.pack_into("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", opt, 0, 0x10B, 14, 0, sizes[0], sizes[1] + sizes[2], 0, text_rva, text_rva,
                     rdata_rva, 0x400000, SA, FA, 6, 0, 0, 0, 6, 0, 0, image_size, 0x400, 0, 2, 0x8100, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    struct.pack_into("<II", opt, 96 + 8, rdata_rva, (n + 1) * 20)  # import directory
    headers = bytes(dos) + coff + bytes(opt)
    sec = b""
    raw = 0x400
    chars = [0x60000020, 0x40000040, 0xC0000040]
    if packed_names:
        chars = [0xE0000080, 0xE0000040, 0xC0000040]
    for nm, rva, sz, ch in zip(names, (text_rva, rdata_rva, data_rva), sizes, chars):
        sec += struct.pack("<8sIIIIIIHHI", nm.ljust(8, b"\x00"), sz, rva, sz, raw, 0, 0, 0, 0, ch)
        raw += sz
    hdr = (headers + sec).ljust(0x400, b"\x00")
    return hdr + bytes(text) + bytes(rdata) + bytes(data)


BEHAVIOUR_STRINGS = {
    "mutex": b"Global\\DFT-Test-Mutex",
    "file": b"C:\\Users\\Public\\dft_test_note.txt",
    "runkey": b"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "valname": b"DFTTestUpdater",
    "cmd": b"cmd.exe /c whoami",
    "agent": b"DFT-test-agent",
    "url": b"http://beacon.dft-test.example.org/check",
}


def make_behaviour_pe() -> bytes:
    """Harmless x86 PE whose code calls Windows APIs, for emulator tests.

    Creates a mutex, writes a small text file, sets an HKCU Run value, runs
    `cmd.exe /c whoami` and requests a URL on an example.org host, then exits.
    It exists only to exercise the emulator and its behaviour rules.
    """
    imports = {"KERNEL32.dll": ["CreateMutexA", "CreateFileA", "WriteFile", "CloseHandle", "WinExec", "ExitProcess"],
               "ADVAPI32.dll": ["RegCreateKeyA", "RegSetValueExA"],
               "WININET.dll": ["InternetOpenA", "InternetOpenUrlA"]}
    blob = bytearray()
    addr = {}
    for k, v in BEHAVIOUR_STRINGS.items():
        addr[k] = len(blob)
        blob += v + b"\x00"
    blob += b"\x00" * (-len(blob) % 4)
    addr["hkey"] = len(blob)
    blob += b"\x00" * 4
    addr["written"] = len(blob)
    blob += b"\x00" * 4

    def build(iat, data_va):
        A = {k: data_va + v for k, v in addr.items()}
        c = bytearray()
        push = lambda v: c.extend(b"\x68" + struct.pack("<I", v & 0xFFFFFFFF))
        call = lambda f: c.extend(b"\xff\x15" + struct.pack("<I", iat[f]))
        push(A["mutex"]); push(0); push(0); call("CreateMutexA")
        push(0); push(0x80); push(2); push(0); push(0); push(0x40000000); push(A["file"]); call("CreateFileA")
        c.extend(b"\x89\xc6")                                   # mov esi, eax
        push(0); push(A["written"]); push(len(BEHAVIOUR_STRINGS["cmd"])); push(A["cmd"]); c.extend(b"\x56"); call("WriteFile")
        c.extend(b"\x56"); call("CloseHandle")
        push(A["hkey"]); push(A["runkey"]); push(0x80000001); call("RegCreateKeyA")
        push(len(BEHAVIOUR_STRINGS["file"]) + 1); push(A["file"]); push(1); push(0); push(A["valname"])
        c.extend(b"\xff\x35" + struct.pack("<I", A["hkey"])); call("RegSetValueExA")
        push(0); push(A["cmd"]); call("WinExec")
        push(0); push(0); push(0); push(1); push(A["agent"]); call("InternetOpenA")
        c.extend(b"\x89\xc7")                                   # mov edi, eax
        push(0); push(0x84000000); push(0); push(0); push(A["url"]); c.extend(b"\x57"); call("InternetOpenUrlA")
        push(0); call("ExitProcess")
        return bytes(c)
    return make_pe(imports, code_builder=build, data_blob=bytes(blob))


# ------------------------------------------------------- windows artifacts
def make_lnk(target=r"C:\Users\victim\AppData\Local\Temp\invoice.exe", args="-silent", created=0x01DA75F3A1B2C3D4,
             accessed=0x01DA75F3A1B2C3D4, written=0x01DA75F3A1B2C3D4, size=73802, volume_serial=0x1A2B3C4D,
             machine_id="desktop-7h3x9q") -> bytes:
    flags = 0x2 | 0x4 | 0x20 | 0x80 | 0x100  # HasLinkInfo, HasName, HasArguments, IsUnicode... (0x80 IsUnicode)
    flags = 0x00000002 | 0x00000004 | 0x00000020 | 0x00000080
    hdr = struct.pack("<I16sIIQQQIIIHH8s", 0x4C, bytes.fromhex("0114020000000000c000000000000046"), flags, 0x20,
                      created, accessed, written, size, 0, 1, 0, 0, b"\x00" * 8)
    # LinkInfo with VolumeID + LocalBasePath
    vol_label = b"OS\x00"
    volid = struct.pack("<IIII", 16 + len(vol_label), 3, volume_serial, 16) + vol_label
    base = target.encode("cp1252") + b"\x00"
    li_hdr_size = 0x1C
    vol_off = li_hdr_size
    base_off = vol_off + len(volid)
    suffix_off = base_off + len(base)
    li_size = suffix_off + 1
    linkinfo = struct.pack("<IIIIIII", li_size, li_hdr_size, 1, vol_off, base_off, 0, suffix_off) + volid + base + b"\x00"
    def sd(s):
        return struct.pack("<H", len(s)) + s.encode("utf-16le")
    strings = sd("Invoice document") + sd(args)
    # TrackerDataBlock with machine id
    mid = machine_id.encode()[:16].ljust(16, b"\x00")
    tracker = struct.pack("<IIII", 0x60, 0xA0000003, 0x58, 0) + mid + b"\x11" * 64
    return hdr + linkinfo + strings + tracker + b"\x00\x00\x00\x00"


def make_recycle_i(original=r"C:\Users\victim\Documents\payroll_2024.xlsx", size=48213, deleted_filetime=0x01DA9F00AABBCCDD, version=2) -> bytes:
    if version == 1:
        return struct.pack("<qqQ", 1, size, deleted_filetime) + original.encode("utf-16le").ljust(520, b"\x00")
    name = original.encode("utf-16le") + b"\x00\x00"
    return struct.pack("<qqQI", 2, size, deleted_filetime, len(name) // 2) + name


def make_prefetch(exe="EVIL.EXE", run_count=3, last_runs=(0x01DA75F3A1B2C3D4,), files=(r"\VOLUME{01d9}\WINDOWS\SYSTEM32\NTDLL.DLL",
                  r"\VOLUME{01d9}\USERS\VICTIM\APPDATA\LOCAL\TEMP\EVIL.EXE"), version=23) -> bytes:
    """Uncompressed SCCA prefetch (version 17/23/26/30 layout for the fields DFT reads)."""
    fn_strings = b"".join(f.encode("utf-16le") + b"\x00\x00" for f in files)
    if version == 17:
        info_size, runs_off, count_off = 68, 0x78, 0x90
    elif version == 23:
        info_size, runs_off, count_off = 156, 0x80, 0x98
    else:
        info_size, runs_off, count_off = 224, 0x80, 0xD0
    hdr_size = 84
    fileinfo = bytearray(info_size)
    fn_off = hdr_size + info_size
    total = fn_off + len(fn_strings)
    buf = bytearray(total)
    struct.pack_into("<I4sI", buf, 0, version, b"SCCA", 0)
    struct.pack_into("<I", buf, 12, total)
    buf[16:16 + 60] = exe.encode("utf-16le")[:58].ljust(60, b"\x00")
    struct.pack_into("<I", buf, 76, 0xDEADBEEF)
    buf[84:84 + info_size] = fileinfo
    struct.pack_into("<II", buf, 100, fn_off, len(fn_strings))
    n = 8 if version >= 26 else 1
    for i, t in enumerate(list(last_runs)[:n]):
        struct.pack_into("<Q", buf, runs_off + i * 8, t)
    struct.pack_into("<I", buf, count_off, run_count)
    buf[fn_off:] = fn_strings
    return bytes(buf)
