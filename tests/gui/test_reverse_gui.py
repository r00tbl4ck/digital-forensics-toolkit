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


def test_memory_editor_page(gui, monkeypatch, tmp_path):
    import shutil
    import subprocess
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QFileDialog, QInputDialog
    from dft.re.cheat import Hotkey
    w, pump, wait, errors = gui
    cc = shutil.which("cc") or shutil.which("gcc")
    if not cc:
        pytest.skip("no C compiler")
    exe = tmp_path / "game_target"
    subprocess.run([cc, "-O0", "-o", str(exe), str(Path(__file__).parents[1] / "fixtures" / "game_target.c")], check=True)
    g = subprocess.Popen([str(exe)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def cmd(c):
        g.stdin.write(c + "\n")
        g.stdin.flush()
        return g.stdout.readline().split()
    player = int(g.stdout.readline().split()[2], 16)
    w.go("Memory editor")
    me = w.pages["Memory editor"]
    try:
        me.attach(g.pid)
        assert "64-bit" in me.proc_label.text()
        me.v1.setText("100")
        me.first_scan()
        wait()
        cmd("hit")
        me.mode.setCurrentIndex(me.mode.findData("decreased_by"))
        me.v1.setText("7")
        me.next_scan()
        wait()
        rows = me.results.model.rows
        assert any(r["_a"] == player for r in rows)
        me.results.view.selectRow(next(i for i in range(me.results.proxy.rowCount())
                                       if me.results.model.row(me.results.proxy.mapToSource(me.results.proxy.index(i, 0)).row())["_a"] == player))
        me.add_selected_results()
        e = me.table.entries[-1]
        assert me.engine.address(e) == player
        monkeypatch.setattr(QInputDialog, "getText", staticmethod(lambda *a, **k: ("555", True)))
        me.change_values([e])
        assert cmd("show")[0] == "555"
        me.items[e.id].setCheckState(0, Qt.Checked)          # freeze via the checkbox
        assert e.active
        cmd("hit")
        pump(0.3)
        assert cmd("show")[0] == "555"
        e.hotkeys.append(Hotkey("F9", "set", "777"))
        me.rebuild()
        me._run_hotkey(e.id, e.hotkeys[0].id)
        pump(0.3)
        assert cmd("show")[0] == "777"
        me.items[e.id].setCheckState(0, Qt.Unchecked)
        assert not e.active
        out = tmp_path / "t.dftct"
        monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(out), "")))
        me.save_table()
        monkeypatch.setattr(QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(out), "")))
        me.open_table()
        assert me.table.entries[-1].hotkeys[0].keys == "F9" and me.engine.read(me.table.entries[-1]) == 777
        me.memory_view(player)
        me.watch(player, "write", "int32")
        me.pointer_scan(player, "int32")
        pump(0.5)
        cmd("hit")
        pump(0.6)
        from dft.gui.workspaces.memedit import MemoryViewer, PointerScanDialog, WatchDialog
        wd = next(x for x in me.findChildren(WatchDialog))
        assert wd.table.model.rowCount() >= 1 and "mov" in wd.table.model.rows[0]["instruction"]
        wd.close()
        ps = next(x for x in me.findChildren(PointerScanDialog))
        ps.levels.setValue(3)
        ps.scan()
        wait()
        assert any(r["offsets"] == "8 0" for r in ps.table.model.rows)
        ps.close()
        mv = next(x for x in me.findChildren(MemoryViewer))
        assert mv.hex.item(0, 0).text() != ""
        mv.close()
        pump(0.3)
        # --- find base address for a plain address entry, then use it for that entry
        from dft.gui.workspaces.memedit import BaseFinderDialog, StructureDialog
        from dft.re.cheat import Entry
        plain = Entry("HP plain", "address", f"{player:X}")
        me.table.entries.append(plain)
        me.rebuild()
        me.find_base(player, "int32", plain)
        bf = next(x for x in me.findChildren(BaseFinderDialog))
        bf.use_code.setChecked(False)
        bf.validate_s.setValue(1)
        bf.run()
        wait()
        assert bf.table.model.rowCount() >= 1 and bf.table.model.rows[0]["offsets"] == "8 0"
        bf.table.view.selectRow(0)
        bf.use()
        assert plain.kind == "pointer" and plain.offsets == ["8", "0"] and me.engine.address(plain) == player
        bf.close()
        # --- dissect: gold is the field at +4 next to health
        me.dissect(plain)
        sd = next(x for x in me.findChildren(StructureDialog))
        row = sd.rows.index(4)
        assert sd.table.item(row, 3).text() == cmd("show")[1]
        sd.add(4, "int32")
        gold = me.table.entries[-1]
        assert gold.kind == "pointer" and gold.offsets == ["8", "4"] and me.engine.read(gold) == int(cmd("show")[1])
        sd.close()
        # --- restart the program: table kept, pointers resolve in the new process; auto-save written
        me.children_procs.append(g)
        me.last_argv = [str(exe)]
        me.restart_btn.setEnabled(True)
        monkeypatch.setattr("dft.gui.workspaces.memedit.confirm", lambda *a, **k: True)
        old_pid = g.pid
        me.restart_program()
        pump(1.5)
        assert me.proc and me.proc.pid != old_pid
        assert me.engine.read(plain) == 100 and me.engine.read(gold) == 31337
        me._autosave()
        from dft.core.config import data_home
        assert (data_home() / "memedit" / "tables" / "game_target.dftct").exists()
        newest = next(p for p in me.children_procs if p.pid == me.proc.pid)
        # --- program ends and is started again outside the Restart button: re-attach automatically
        newest.kill()
        newest.wait()
        pump(0.6)
        assert me.proc is None
        g2 = subprocess.Popen([str(exe)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        me.children_procs.append(g2)
        try:
            for _ in range(40):
                pump(0.1)
                if me.proc and me.proc.pid == g2.pid:
                    break
            assert me.proc and me.proc.pid == g2.pid and me.engine.read(gold) == 31337
        finally:
            g2.kill()
            g2.wait()
    finally:
        for p in me.children_procs + [g]:
            if p.poll() is None:
                p.kill()
                p.wait()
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


def test_pages_detach_into_windows_and_dock_back(gui):
    from PySide6.QtCore import QPoint
    w, pump, wait, errors = gui
    w.go("Memory editor")
    page = w.pages["Memory editor"]
    assert page.window() is w
    w.detach("Memory editor", QPoint(100, 100))           # the drag-out path passes the drop position
    pump(0.2)
    win = w.detached["Memory editor"]
    assert page.window() is win and win.isVisible() and win.windowTitle().startswith("Memory editor")
    assert w.stack.currentWidget() is w.placeholders["Memory editor"]
    # the main window keeps working on another page meanwhile
    w.go("Disassembler")
    assert w.stack.currentWidget() is w.wrappers["Disassembler"]
    page.notify("hello")                                   # toasts show on the page's own window
    pump(0.1)
    from dft.gui.widgets import Toast
    assert win.findChildren(Toast)
    # a second detached page at the same time
    w.detach("Hex viewer")
    assert set(w.detached) == {"Memory editor", "Hex viewer"}
    # selecting a detached page in the sidebar raises its window instead of showing it twice
    w.go("Memory editor")
    assert w.stack.currentWidget() is w.placeholders["Memory editor"]
    # closing the window puts the page back
    win.close()
    pump(0.2)
    assert "Memory editor" not in w.detached and page.window() is w
    assert w.stack.currentWidget() is w.wrappers["Memory editor"]
    w.dock("Hex viewer")
    assert not w.detached and w.pages["Hex viewer"].window() is w
    assert errors == []


def test_appearance_settings_apply_live(gui):
    from PySide6.QtWidgets import QApplication
    from dft.gui.theme import ACCENTS
    w, pump, wait, errors = gui
    w.go("Settings")
    box = w.pages["Settings"].appearance
    amber = next(b for b in box.swatches.buttons() if b.property("accent") == "amber")
    amber.click()
    box.density.setCurrentText("compact")
    box.size.setCurrentText("large")
    pump(0.1)
    s = w.state.settings()
    assert s["ui_accent"] == "amber" and s["ui_density"] == "compact" and s["ui_size"] == "large"
    qss = QApplication.instance().styleSheet()
    assert ACCENTS["amber"][0] in qss and "font-size: 15px" in qss and w.colors["accent"] == ACCENTS["amber"][0]
    box.theme.setCurrentText("light")
    pump(0.1)
    assert w.colors["name"] == "light" and not w.terminal
    box.reset()
    assert w.state.settings()["theme"] == "terminal" and w.state.settings()["ui_accent"] == "theme default"
    assert errors == []
