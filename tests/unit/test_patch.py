"""Binary patching on synthetic PEs: the original file is never modified."""
from __future__ import annotations

import hashlib
import json

import pytest

pytest.importorskip("capstone")

# push ebp; mov ebp,esp; cmp eax,1; je +5 (to xor); mov eax,2; xor eax,eax; pop ebp; ret
CODE = bytes.fromhex("55 89e5 83f801 7405 b802000000 31c0 5d c3".replace(" ", ""))


@pytest.fixture
def pe(tmp_path):
    from dft.utils.synthetic_files import make_pe
    p = tmp_path / "orig.exe"
    p.write_bytes(make_pe({"KERNEL32.dll": ["ExitProcess"]}, code_builder=lambda iat, data: CODE))
    p.chmod(0o444)
    return p


def _patcher(p):
    from dft.re.binary import load
    from dft.re.patch import Patcher
    return Patcher(load(str(p)))


def test_invert_force_nop_and_revert(pe):
    from dft.re.patch import PatchError
    pt = _patcher(pe)
    jcc = 0x401006
    p = pt.invert_jump(jcc)
    assert p.old == b"\x74\x05" and p.new == b"\x75\x05"
    assert pt._decode(jcc).mnemonic == "jne"            # the in-memory binary shows the patched code
    with pytest.raises(PatchError):
        pt.nop(jcc)                                     # overlapping patch refused
    pt.revert(jcc)
    assert pt._decode(jcc).mnemonic == "je"
    f = pt.force_jump(jcc)
    assert f.new == b"\xeb\x05"
    n = pt.nop(0x401008)                                # mov eax, 2 (5 bytes)
    assert n.new == b"\x90" * 5


def test_assemble_pads_with_nops_to_instruction_boundary(pe):
    pytest.importorskip("keystone")
    pt = _patcher(pe)
    p = pt.assemble_at(0x401003, "xor eax, eax")        # 2 bytes over the 3-byte cmp eax,1
    assert p.new == b"\x31\xc0\x90" and "asm: xor eax, eax" == p.note
    plan = pt.plan(0x401008, pt.assemble("mov eax, 0x12345678; nop", 0x401008))
    assert plan["overwrites"][:2] == ["mov eax, 2", "xor eax, eax"]


def test_save_writes_a_copy_and_a_record(pe, tmp_path):
    from dft.re.patch import PatchError
    before = hashlib.sha256(pe.read_bytes()).hexdigest()
    pt = _patcher(pe)
    pt.invert_jump(0x401006)
    with pytest.raises(PatchError):
        pt.save(pe)                                     # never over the original
    rec = pt.save(tmp_path / "patched.exe")
    assert hashlib.sha256(pe.read_bytes()).hexdigest() == before
    data = (tmp_path / "patched.exe").read_bytes()
    off = rec["patches"][0]["offset"]
    assert data[off:off + 2] == b"\x75\x05" and rec["source_sha256"] == before
    saved = json.loads((tmp_path / "patched.exe.patches.json").read_text())
    assert saved["patched_sha256"] == hashlib.sha256(data).hexdigest()


def test_language_detection_markers():
    from dft.re.langdetect import detect
    from dft.utils.synthetic_files import make_pe
    go = detect(b"\x7fELF" + b"\x00" * 60 + b"Go build ID: \"abc\" runtime.gopanic go1.22.3")
    assert go[0].language == "Go" and go[0].confidence == "high" and "go1.22.3" in go[0].toolchain
    rust = detect(b"MZ" + b"\x00" * 100 + b"rust_begin_unwind /rustc/" + b"a" * 40 + b" core::panicking")
    assert rust[0].language == "Rust"
    pyi = detect(b"MZ" + b"\x00" * 100 + b"PYZ-00.pyz _MEIPASS python311.dll")
    assert pyi[0].language == "Python" and "pyc" in pyi[0].readable_source
    c = detect(b"\x7fELF" + b"\x00" * 60 + b"GCC: (GNU) 13.2.0 __cxa_finalize")
    assert c[0].language == "C"                         # __cxa_finalize alone does not make it C++
    upx = detect(b"MZ" + b"\x00" * 100 + b"UPX!")
    assert any(d.toolchain == "UPX packer" for d in upx)
    unk = detect(make_pe())
    assert unk and all(d.evidence for d in unk)          # every verdict carries its evidence
