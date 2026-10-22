from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QHBoxLayout, QInputDialog, QLabel,
                               QLineEdit, QPlainTextEdit, QPushButton, QSplitter, QTabWidget, QTextBrowser)

from dft.evidence.manager import ACQUISITION_TYPES, EVIDENCE_TYPES, EvidenceManager, guess_evidence_type
from dft.gui.widgets import DataTable, PathEdit, confirm, error
from dft.gui.workers import Task
from dft.gui.workspaces.base import Workspace, vbox


class EvidenceDialog(QDialog):
    def __init__(self, parent, settings: dict):
        super().__init__(parent)
        self.setWindowTitle("Register evidence")
        self.setMinimumWidth(640)
        f = QFormLayout(self)
        self.path = PathEdit()
        self.path.edit.textChanged.connect(self._guess)
        self.name = QLineEdit()
        self.type = QComboBox()
        for k, v in EVIDENCE_TYPES.items():
            self.type.addItem(v, k)
        self.acq = QComboBox()
        self.acq.setEditable(True)
        self.acq.addItem("(automatic)")
        self.acq.addItems(ACQUISITION_TYPES)
        self.method = QLineEdit()
        self.method.setPlaceholderText("e.g. FTK Imager 4.7 with Tableau T35u write-blocker")
        self.by = QLineEdit(settings.get("investigator_name", ""))
        self.at = QLineEdit()
        self.at.setPlaceholderText("acquisition date/time (ISO 8601, UTC)")
        self.tz = QLineEdit()
        self.tz.setPlaceholderText("IANA zone of the source system's local timestamps, e.g. Europe/Warsaw (leave blank if unknown)")
        self.mode = QComboBox()
        self.mode.addItems(["automatic", "copy", "reference"])
        self.mode.setToolTip("copy: hash-verified read-only copy into the case store (files up to the configured threshold)\n"
                             "reference: original stays in place and is only ever opened read-only")
        self.desc = QPlainTextEdit()
        self.desc.setFixedHeight(70)
        self.hint = QLabel()
        self.hint.setObjectName("Muted")
        self.hint.setWordWrap(True)
        for lbl, w in (("File or folder *", self.path), ("Name", self.name), ("Evidence type", self.type), ("Acquisition type", self.acq),
                       ("Acquisition method / tool", self.method), ("Acquired by", self.by), ("Acquired at", self.at),
                       ("Source timezone", self.tz), ("Storage", self.mode), ("Description", self.desc), ("", self.hint)):
            f.addRow(lbl, w)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        f.addRow(bb)

    def _guess(self, t):
        p = Path(t)
        if p.exists():
            try:
                g = guess_evidence_type(p)
                self.type.setCurrentIndex(self.type.findData(g))
                self.hint.setText(f"Detected type: {EVIDENCE_TYPES[g]}. The original is never modified; it is hashed on registration "
                                  "and every later access is logged in the chain of custody.")
            except Exception as e:
                self.hint.setText(str(e))
            if not self.name.text():
                self.name.setText(p.name)

    def values(self):
        a = self.acq.currentText()
        return dict(path=self.path.text(), name=self.name.text().strip(), evidence_type=self.type.currentData(),
                    acquisition_type=None if a.startswith("(") else a, acquisition_method=self.method.text().strip(),
                    acquired_by=self.by.text().strip(), acquired_at=self.at.text().strip(), source_timezone=self.tz.text().strip(),
                    storage_mode=None if self.mode.currentText() == "automatic" else self.mode.currentText(),
                    description=self.desc.toPlainText())


class AcquireDialog(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Create bit-for-bit image")
        self.setMinimumWidth(620)
        f = QFormLayout(self)
        self.src = QLineEdit()
        self.src.setPlaceholderText("/dev/sdX (block device - requires read permission) or a file")
        self.dst = PathEdit(placeholder="destination image file (.dd)")
        self.dst.edit.setPlaceholderText("destination .dd path")
        self.notes = QLineEdit()
        info = QLabel("Reads the source sequentially, hashes on the fly (MD5/SHA-1/SHA-256), zero-fills unreadable sectors and logs "
                      "them, re-verifies the written image and writes an .acquisition.json log. A hardware write-blocker is still "
                      "required to guarantee the source is not modified by the operating system.")
        info.setWordWrap(True)
        info.setObjectName("Muted")
        f.addRow("Source", self.src)
        f.addRow("Destination", self.dst)
        f.addRow("Notes", self.notes)
        f.addRow(info)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        f.addRow(bb)


class EvidenceWorkspace(Workspace):
    title = "Evidence"
    subtitle = "Register, verify and track evidence; chain of custody"
    topics = ("evidence", "cases")

    def __init__(self, state, main):
        super().__init__(state, main)
        self.em = EvidenceManager(state.db)
        lay = vbox(self)
        bar = QHBoxLayout()
        for text, fn, prim in (("Add evidence", self.add, True), ("Verify selected", self.verify, False), ("Verify all", self.verify_all, False),
                               ("Record transfer", self.transfer, False), ("Edit notes", self.edit, False),
                               ("Open location", self.open_loc, False), ("Acquire image...", self.acquire, False)):
            b = QPushButton(text)
            if prim:
                b.setObjectName("Primary")
            b.clicked.connect(fn)
            bar.addWidget(b)
        bar.addStretch()
        lay.addLayout(bar)
        self.msg = self.no_case_label()
        lay.addWidget(self.msg)
        sp = QSplitter(Qt.Vertical)
        self.table = DataTable(columns=["id", "name", "evidence_type", "size", "storage_mode", "status", "last_verify_result", "sha256"])
        self.table.view.selectionModel().currentRowChanged.connect(lambda *_: self._details())
        sp.addWidget(self.table)
        self.tabs = QTabWidget()
        self.detail = QTextBrowser()
        self.custody = DataTable(columns=["timestamp", "action", "actor", "details", "entry_hash"])
        self.analyses = DataTable(columns=["id", "module", "status", "started_at", "finished_at"])
        self.analyses.view.doubleClicked.connect(self._open_analysis)
        self.tabs.addTab(self.detail, "Details & hashes")
        self.tabs.addTab(self.custody, "Chain of custody")
        self.tabs.addTab(self.analyses, "Analyses")
        sp.addWidget(self.tabs)
        sp.setSizes([330, 300])
        lay.addWidget(sp, 1)

    def refresh(self):
        cid = self.state.case_id
        self.msg.setVisible(not cid)
        rows = self.em.list(cid) if cid else []
        self.table.set_rows(rows, ["id", "name", "evidence_type", "size", "storage_mode", "status", "last_verify_result", "sha256"])
        self._details()

    def _sel(self):
        r = self.table.current_row()
        return r["id"] if r else None

    def _details(self):
        eid = self._sel()
        if not eid:
            self.detail.setHtml("")
            self.custody.set_rows([])
            self.analyses.set_rows([])
            return
        from html import escape
        e = self.em.get(eid)
        rows = "".join(f"<tr><td><b>{escape(k)}</b></td><td><code>{escape(str(v))}</code></td></tr>" for k, v in e.items() if v not in (None, ""))
        self.detail.setHtml(f"<table cellpadding=3>{rows}</table>")
        self.custody.set_rows(self.em.custody_chain(eid), ["timestamp", "action", "actor", "details", "entry_hash"])
        self.analyses.set_rows([dict(r) for r in self.state.db.q("SELECT id, module, status, started_at, finished_at FROM analyses "
                                                                 "WHERE evidence_id=? ORDER BY id", (eid,))])

    def _open_analysis(self, *_):
        r = self.analyses.current_row()
        if r:
            self.main.open_analysis(r["id"])

    def add(self):
        if not self.state.case_id:
            return error(self, "Select an investigation first.")
        d = EvidenceDialog(self, self.state.settings())
        if not d.exec():
            return
        v = d.values()
        if not v["path"]:
            return error(self, "Choose a file or folder.")
        cid = self.state.case_id

        def work(progress=None, cancelled=None):
            p = v.pop("path")
            return self.em.register(cid, p, progress=progress, cancelled=cancelled, **v)

        def done(ev):
            self.state.data_changed.emit("evidence")
            self.notify(f"Registered {ev['id']} ({ev['storage_mode']})")
        self.main.run_task(Task(f"Register {Path(v['path']).name}", work), done)

    def verify(self):
        eid = self._sel()
        if not eid:
            return

        def done(r):
            self.state.data_changed.emit("evidence")
            self.notify(f"{eid}: {'hashes match' if r['ok'] else 'VERIFICATION FAILED'}", "info" if r["ok"] else "error")
        self.main.run_task(Task(f"Verify {eid}", lambda progress=None, cancelled=None: self.em.verify(eid, progress, cancelled)), done)

    def verify_all(self):
        cid = self.state.case_id
        if not cid:
            return

        def done(rs):
            bad = [r["evidence_id"] for r in rs if not r["ok"]]
            self.state.data_changed.emit("evidence")
            self.notify(f"{len(rs)} item(s) verified" + (f"; FAILED: {', '.join(bad)}" if bad else ", all hashes match"), "error" if bad else "info")
        self.main.run_task(Task("Verify all evidence", lambda progress=None, cancelled=None: self.em.verify_all(cid, progress, cancelled)), done)

    def transfer(self):
        eid = self._sel()
        if not eid:
            return
        frm, ok = QInputDialog.getText(self, "Custody transfer", "Released by:")
        if not ok:
            return
        to, ok = QInputDialog.getText(self, "Custody transfer", "Received by:")
        if not ok:
            return
        reason, ok = QInputDialog.getText(self, "Custody transfer", "Reason / purpose:")
        if not ok:
            return
        loc, _ = QInputDialog.getText(self, "Custody transfer", "Location (optional):")
        self.em.transfer(eid, frm, to, reason, loc)
        self._details()

    def edit(self):
        eid = self._sel()
        if not eid:
            return
        e = self.em.get(eid)
        text, ok = QInputDialog.getMultiLineText(self, "Evidence notes", "Notes (hashes, paths and acquisition data are immutable):",
                                                 e.get("notes") or "")
        if ok:
            self.em.update(eid, notes=text)
            self._details()

    def open_loc(self):
        eid = self._sel()
        if eid:
            p = Path(self.em.get(eid)["storage_path"])
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(p if p.is_dir() else p.parent)))

    def acquire(self):
        d = AcquireDialog(self)
        if not d.exec():
            return
        src, dst = d.src.text().strip(), d.dst.text()
        if not src or not dst:
            return error(self, "Source and destination are required.")
        from dft.acquisition.imaging import acquire_image
        inv = self.state.settings().get("investigator_name", "")

        def done(r):
            self.notify(f"Image written: {r.get('dest') or dst}")
            if self.state.case_id and confirm(self, "Register image", "Register the new image as evidence in the current case?"):
                self.main.run_task(Task("Register image", lambda progress=None, cancelled=None: self.em.register(
                    self.state.case_id, dst, acquisition_type="physical (bit-for-bit image)", acquisition_method="DFT acquire_image",
                    acquired_by=inv, progress=progress, cancelled=cancelled)), lambda *_: self.state.data_changed.emit("evidence"))
        self.main.run_task(Task(f"Acquire {src}", lambda progress=None, cancelled=None: acquire_image(
            src, dst, examiner=inv, notes=d.notes.text(), progress=progress, cancelled=cancelled)), done)
