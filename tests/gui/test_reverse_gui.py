"""Offscreen smoke tests of the reverse-engineering pages (synthetic, harmless samples only)."""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")
pytest.importorskip("capstone")


@pytest.fixture
def gui(dft_home, monkeypatch):
    from PySide6.QtWidgets import QApplication, QDialog, QMessageBox
    errors = []
    monkeypatch.setattr(QMessageBox, "question", staticmethod(lambda *a, **k: QMessageBox.Yes))
    monkeypatch.setattr(QMessageBox, "exec", lambda self: errors.append(self.text()) or 0)
    monkeypatch.setattr(QDialog, "exec", lambda self: 0)
    app = QApplication.instance() or QApplication(sys.argv)
    from dft.gui.app import MainWindow
    from dft.gui.state import AppState
    st = AppState()
    w = MainWindow(st)
    w.show()

    def pump(sec=0.2):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents()
            time.sleep(0.01)

    def wait(timeout=120):
        end = time.time() + timeout
        while st.tasks.running() and time.time() < end:
            pump(0.05)
        pump(0.3)
    yield w, pump, wait, errors
    w.close()


@pytest.fixture
def behaviour_exe(tmp_path):
    from dft.utils.synthetic_files import make_behaviour_pe
    p = tmp_path / "behaviour.exe"
    p.write_bytes(make_behaviour_pe())
    return str(p)


def _adhoc(page, path):
    page.sample.combo.setCurrentIndex(page.sample.combo.findData("__adhoc__"))
    page.sample.path.setText(path)


def test_disassembler_page(gui, behaviour_exe):
    w, pump, wait, errors = gui
    w.go("Disassembler")
    d = w.pages["Disassembler"]
    d.auto_c.setChecked(False)                 # Ghidra is exercised by its own slow test
    _adhoc(d, behaviour_exe)
    d.analyze()
    wait()
    assert d.funcs.model.rowCount() >= 1
    assert "WinExec" in " ".join(r["import"] for r in d.imports.model.rows)
    assert "push" in d.asm.toPlainText()
    assert d.graph.scene().items()
    d.addr.setText("0x401000")
    d.goto()
    assert errors == []


def test_dynamic_emulation_page(gui, behaviour_exe):
    pytest.importorskip("speakeasy")
    w, pump, wait, errors = gui
    w.go("Dynamic analysis")
    wait()
    dy = w.pages["Dynamic analysis"]
    assert not dy.r_vm.isEnabled()            # no VM configured -> VM mode cannot be chosen
    _adhoc(dy, behaviour_exe)
    dy.run()
    wait()
    text = dy.result.summary.toPlainText()
    assert "emulation" in text
    assert errors == []


def test_debugger_page(gui, behaviour_exe):
    pytest.importorskip("speakeasy")
    w, pump, wait, errors = gui
    w.go("Debugger")
    db = w.pages["Debugger"]
    _adhoc(db, behaviour_exe)
    db.bp_edit.setText("RegSetValueExA")
    db.add_bp()
    db.start()
    for _ in range(1200):                     # wait for the UI to show the pause, not just the emulator thread
        pump(0.05)
        if "entry" in db.status.text():
            break
    assert "entry" in db.status.text()
    db._do("cont")
    for _ in range(200):
        pump(0.05)
        if "RegSetValueExA" in db.status.text():
            break
    assert "RegSetValueExA" in db.status.text()
    db.stop()
    pump(0.5)
    assert errors == []


def test_memory_scanner_page(gui, monkeypatch):
    from PySide6.QtWidgets import QInputDialog
    w, pump, wait, errors = gui
    target = Path(__file__).parents[1] / "fixtures" / "mem_target.py"
    monkeypatch.setattr(QInputDialog, "getText", staticmethod(lambda *a, **k: (f"{sys.executable} {target}", True)))
    w.go("Memory scanner")
    ms = w.pages["Memory scanner"]
    try:
        ms.start_program()
        pump(1.5)
        assert "Attached" in ms.attached.text()
        ms.v1.setText("48151623")
        ms.first_scan()
        wait()
        assert ms.results.model.rowCount() >= 1
    finally:
        for p in ms.children:
            p.terminate()
    assert errors == []


def test_disassembler_patch_and_save_copy(gui, behaviour_exe, tmp_path, monkeypatch):
    import hashlib
    from PySide6.QtWidgets import QFileDialog
    w, pump, wait, errors = gui
    w.go("Disassembler")
    d = w.pages["Disassembler"]
    d.auto_c.setChecked(False)
    _adhoc(d, behaviour_exe)
    d.analyze()
    wait()
    assert "Written in:" in d.info.text()
    before = hashlib.sha256(Path(behaviour_exe).read_bytes()).hexdigest()
    va = d.bin.entry
    d._patch(lambda: d.patcher.nop(va), va)
    wait()
    assert d.patch_table.model.rowCount() == 1
    assert "nop" in d.asm.toPlainText() and "✎" in d.asm.toPlainText()
    out = tmp_path / "patched.exe"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(out), "")))
    d.save_patched()
    assert out.exists() and (tmp_path / "patched.exe.patches.json").exists()
    assert hashlib.sha256(Path(behaviour_exe).read_bytes()).hexdigest() == before
    d._revert(va)
    wait()
    assert d.patch_table.model.rowCount() == 0
    assert errors == []
