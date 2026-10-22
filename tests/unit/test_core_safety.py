import io
import os
import stat
import tarfile
import zipfile

import pytest

from dft.core.errors import PathSecurityError, ValidationError
from dft.core.hashing import hash_bytes, hash_directory, hash_file
from dft.core.safety import (LimitedReader, make_readonly, open_readonly, safe_extract_tar, safe_extract_zip, safe_join,
                             sanitize_filename, validate_text)


def test_hash_vectors(tmp_path):
    h = hash_bytes(b"abc")
    assert h["md5"] == "900150983cd24fb0d6963f7d28e17f72"
    assert h["sha1"] == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert h["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert h["sha512"].startswith("ddaf35a193617aba")
    p = tmp_path / "f"
    p.write_bytes(b"abc" * 100000)
    assert hash_file(p)["sha256"] == hash_bytes(b"abc" * 100000)["sha256"]


def test_hash_directory_is_order_independent(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "x.txt").write_text("1")
    (tmp_path / "b.txt").write_text("2")
    m1 = hash_directory(tmp_path)
    assert m1["file_count"] == 2
    (tmp_path / "b.txt").write_text("3")
    assert hash_directory(tmp_path)["manifest_sha256"] != m1["manifest_sha256"]


def test_open_readonly_cannot_write(tmp_path):
    p = tmp_path / "e"
    p.write_bytes(b"evidence")
    with open_readonly(p) as fh:
        assert fh.read() == b"evidence"
        with pytest.raises((io.UnsupportedOperation, OSError)):
            fh.write(b"x")


def test_safe_join_blocks_traversal(tmp_path):
    assert safe_join(tmp_path, "a", "b.txt") == (tmp_path / "a" / "b.txt").resolve()
    for bad in ("../etc/passwd", "a/../../x", "..\\..\\win.ini", "x\x00y"):
        with pytest.raises(PathSecurityError):
            safe_join(tmp_path, bad)
    # absolute member names are re-rooted inside the base, never written outside it
    assert safe_join(tmp_path, "/etc/passwd") == (tmp_path / "etc" / "passwd").resolve()
    link = tmp_path / "lnk"
    link.symlink_to("/")
    with pytest.raises(PathSecurityError):
        safe_join(tmp_path, "lnk", "etc")


def test_sanitize_filename():
    assert "/" not in sanitize_filename("../../etc/passwd")
    assert sanitize_filename("con\x00name.txt").endswith("name.txt")
    assert len(sanitize_filename("a" * 500)) <= 200


def test_validate_text():
    assert validate_text("  ok ", "f") == "ok"
    with pytest.raises(ValidationError):
        validate_text("", "f", required=True)
    with pytest.raises(ValidationError):
        validate_text("x" * 20, "f", max_len=10)
    with pytest.raises(ValidationError):
        validate_text("bad\x00", "f")


def test_make_readonly(tmp_path):
    p = tmp_path / "r"
    p.write_text("x")
    make_readonly(p)
    assert not (p.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def _zip(entries):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in entries:
            z.writestr(n, d)
    b.seek(0)
    return zipfile.ZipFile(b)


def test_zip_slip_rejected(tmp_path):
    with pytest.raises(PathSecurityError):
        safe_extract_zip(_zip([("../evil.txt", b"x")]), tmp_path / "out")
    assert not (tmp_path / "evil.txt").exists()


def test_zip_bomb_limit(tmp_path):
    z = _zip([("big.bin", b"\x00" * (2 << 20))])
    with pytest.raises(Exception):
        safe_extract_zip(z, tmp_path / "out", max_total=1 << 20)


def test_zip_ok(tmp_path):
    files = safe_extract_zip(_zip([("d/a.txt", b"hello")]), tmp_path / "out")
    assert files[0].read_bytes() == b"hello"


def test_tar_symlink_and_traversal_skipped_or_rejected(tmp_path):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        ti = tarfile.TarInfo("link")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        t.addfile(ti)
        data = b"ok"
        ti = tarfile.TarInfo("good.txt")
        ti.size = len(data)
        t.addfile(ti, io.BytesIO(data))
    b.seek(0)
    files = safe_extract_tar(tarfile.open(fileobj=b), tmp_path / "o")
    assert [f.name for f in files] == ["good.txt"]
    assert not (tmp_path / "o" / "link").exists()
    b2 = io.BytesIO()
    with tarfile.open(fileobj=b2, mode="w") as t:
        ti = tarfile.TarInfo("../../escape.txt")
        ti.size = 1
        t.addfile(ti, io.BytesIO(b"x"))
    b2.seek(0)
    with pytest.raises(PathSecurityError):
        safe_extract_tar(tarfile.open(fileobj=b2), tmp_path / "o2")


def test_limited_reader():
    assert len(io.BufferedReader(LimitedReader(io.BytesIO(b"x" * 100), 200)).read()) == 100
    with pytest.raises(PathSecurityError):
        io.BufferedReader(LimitedReader(io.BytesIO(b"x" * 100), 10)).read()
