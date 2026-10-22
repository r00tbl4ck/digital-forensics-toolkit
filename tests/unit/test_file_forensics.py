import os
import zipfile
import io

import pytest

from dft.modules.file_forensics import binary, carving, identify, signatures
from dft.utils import synthetic_files as F


def test_identify_by_content_and_mismatch(tmp_path):
    p = tmp_path / "holiday.txt"
    p.write_bytes(F.make_jpeg())
    info = identify.identify_file(p)
    assert info["type"].lower().startswith("jpeg") and info["extension_mismatch"]
    q = tmp_path / "doc.pdf"
    q.write_bytes(F.make_pdf())
    assert not identify.identify_file(q)["extension_mismatch"]


def test_zip_refinement(tmp_path):
    p = tmp_path / "x.docx"
    p.write_bytes(F.make_docx())
    info = identify.identify_file(p)
    assert info["subtype"] == "docx" and info["category"] == "document" and not info["extension_mismatch"]


def test_entropy():
    assert identify.shannon_entropy(b"\x00" * 1000) == 0.0
    assert identify.shannon_entropy(os.urandom(1 << 16)) > 7.9
    assert abs(identify.shannon_entropy(bytes(range(256))) - 8.0) < 1e-9


def test_text_detection():
    assert signatures.looks_like_text(b"hello world\n" * 10)
    assert not signatures.looks_like_text(os.urandom(512))


def test_carving_recovers_embedded_files(tmp_path):
    jpg, png, pdf = F.make_jpeg(), F.make_png(), F.make_pdf()
    zb = io.BytesIO()
    with zipfile.ZipFile(zb, "w") as z:
        z.writestr("a.txt", "hello" * 50)
    blob = os.urandom(3000) + jpg + os.urandom(1111) + png + b"\x00" * 777 + pdf + os.urandom(500) + zb.getvalue() + os.urandom(900)
    img = tmp_path / "blob.bin"
    img.write_bytes(blob)
    res = carving.carve(img, tmp_path / "out", ["jpeg", "png", "pdf", "zip"])
    got = {r["type"]: open(r["file"], "rb").read() for r in res}
    assert got["jpeg"] == jpg
    assert got["png"] == png
    assert got["pdf"].startswith(b"%PDF") and b"%%EOF" in got["pdf"][-10:]
    assert got["zip"] == zb.getvalue()


def test_carving_truncated_input_does_not_crash(tmp_path):
    jpg = F.make_jpeg()
    p = tmp_path / "t.bin"
    p.write_bytes(b"\x00" * 100 + jpg[: len(jpg) // 2])
    carving.carve(p, tmp_path / "o", ["jpeg"])     # must not raise


def test_search_and_diff(tmp_path):
    a = tmp_path / "a"
    b = tmp_path / "b"
    data = bytearray(os.urandom(300000))
    data[1000:1004] = b"\xde\xad\xbe\xef"
    data[250000:250004] = b"\xde\xad\xbe\xef"
    a.write_bytes(data)
    assert binary.search_file(a, binary.parse_hex_pattern("de ad be ef")) [:2] == [1000, 250000] or \
        1000 in binary.search_file(a, b"\xde\xad\xbe\xef")
    data[5] ^= 0xFF
    data[6] ^= 0xFF
    data[200000] ^= 0x01
    b.write_bytes(bytes(data) + b"extra")
    d = binary.binary_diff(a, b)
    assert d["diff_ranges"][:2] == [(5, 2), (200000, 1)] and d["size_difference"] == 5 and not d["identical"]
    with pytest.raises(ValueError):
        binary.parse_hex_pattern("abc")


def test_strings():
    s = binary.extract_strings(b"\x00\x01hello world\x00\x00" + "wide text".encode("utf-16le") + b"\x00\x00", 5)
    vals = {x[2] for x in s}
    assert "hello world" in vals and "wide text" in vals


def test_file_modules(ctx_factory, tmp_path):
    from dft.modules.file_forensics.module import MODULES
    mods = {m.name: m() for m in MODULES}
    d = tmp_path / "tree"
    d.mkdir()
    (d / "a.jpg").write_bytes(F.make_jpeg())
    (d / "copy.jpg").write_bytes(F.make_jpeg())
    (d / "notes.txt").write_bytes(F.make_pe())          # executable disguised as text
    (d / ".hidden").write_text("secret")
    r = mods["file.scan"].run(ctx_factory(d)).finish()
    sus = [f for f in r.findings if f.title.startswith("Suspicious file")]
    assert sus and "does not match content" in sus[0].description
    assert r.summary == {**r.summary, "files": 4, "duplicates_groups": 1, "hidden": 1, "extension_mismatches": 1}
    r2 = mods["file.identify"].run(ctx_factory(d / "notes.txt")).finish()
    assert r2.summary["type"].lower().startswith(("pe", "ms-dos", "windows"))
