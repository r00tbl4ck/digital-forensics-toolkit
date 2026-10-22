from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QLineEdit,
                               QPlainTextEdit, QPushButton, QSplitter, QTabWidget, QVBoxLayout, QWidget, QCheckBox)

from dft.core.cases import CaseManager
from dft.gui.widgets import DataTable, confirm, error
from dft.gui.workers import Task
from dft.gui.workspaces.base import Workspace, vbox


class CaseDialog(QDialog):
    def __init__(self, parent, case: dict | None = None, defaults: dict | None = None):
        super().__init__(parent)
        self.setWindowTitle("Edit investigation" if case else "New investigation")
        self.setMinimumWidth(560)
        f = QFormLayout(self)
        case = case or {}
        d = defaults or {}
        self.name = QLineEdit(case.get("name", ""))
        self.desc = QPlainTextEdit(case.get("description", ""))
        self.desc.setFixedHeight(90)
        self.inv = QLineEdit(case.get("investigator", d.get("investigator_name", "")))
        self.org = QLineEdit(case.get("organization", d.get("investigator_org", "")))
        self.prio = QComboBox()
        self.prio.addItems(["low", "normal", "high", "critical"])
        self.prio.setCurrentText(case.get("priority", "normal"))
        self.status = QComboBox()
        self.status.addItems(["open", "in_progress", "closed"])
        self.status.setCurrentText(case.get("status", "open") if case.get("status") != "archived" else "closed")
        self.tags = QLineEdit(case.get("tags", ""))
        self.concl = QPlainTextEdit(case.get("conclusions", ""))
        self.concl.setFixedHeight(110)
        self.concl.setPlaceholderText("Investigator conclusions (appear as layer 4 'Conclusions' in reports)")
        for lbl, w in (("Name *", self.name), ("Description", self.desc), ("Investigator", self.inv), ("Organization", self.org),
                       ("Priority", self.prio), ("Status", self.status), ("Tags (comma separated)", self.tags), ("Conclusions", self.concl)):
            f.addRow(lbl, w)
        if not case:
            self.status.setEnabled(False)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        f.addRow(bb)

    def values(self):
        return {"name": self.name.text().strip(), "description": self.desc.toPlainText(), "investigator": self.inv.text().strip(),
                "organization": self.org.text().strip(), "priority": self.prio.currentText(), "tags": self.tags.text().strip(),
                "status": self.status.currentText(), "conclusions": self.concl.toPlainText()}


class Investigations(Workspace):
    title = "Investigations"
    subtitle = "Create, search, archive, export and import cases"
    topics = ("cases",)

    def __init__(self, state, main):
        super().__init__(state, main)
        self.cm = CaseManager(state.db)
        lay = vbox(self)
        bar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search name, ID, description, tags, investigator...")
        self.search.returnPressed.connect(self.refresh)
        self.status = QComboBox()
        self.status.addItems(["all", "open", "in_progress", "closed", "archived"])
        self.status.currentIndexChanged.connect(self.refresh)
        bar.addWidget(self.search, 1)
        bar.addWidget(self.status)
        for text, fn, prim in (("New", self.new, True), ("Open", self.open_sel, False), ("Edit", self.edit, False),
                               ("Archive", self.archive, False), ("Reopen", self.reopen, False), ("Export...", self.export, False),
                               ("Import...", self.import_, False)):
            b = QPushButton(text)
            if prim:
                b.setObjectName("Primary")
            b.clicked.connect(fn)
            bar.addWidget(b)
        lay.addLayout(bar)
        sp = QSplitter(Qt.Vertical)
        self.table = DataTable(columns=["id", "name", "status", "priority", "investigator", "tags", "created_at", "updated_at"])
        self.table.view.doubleClicked.connect(lambda *_: self.open_sel())
        self.table.view.selectionModel().currentRowChanged.connect(lambda *_: self._details())
        sp.addWidget(self.table)
        self.tabs = QTabWidget()
        self.notes = DataTable(columns=["created_at", "author", "content"])
        nw = QWidget()
        nl = QVBoxLayout(nw)
        nl.setContentsMargins(0, 6, 0, 0)
        self.note_edit = QPlainTextEdit()
        self.note_edit.setPlaceholderText("Add a case note (timestamped, attributed and recorded in the audit log)...")
        self.note_edit.setFixedHeight(64)
        nb = QPushButton("Add note")
        nb.clicked.connect(self.add_note)
        nl.addWidget(self.notes)
        nl.addWidget(self.note_edit)
        nl.addWidget(nb, alignment=Qt.AlignRight)
        self.hist = DataTable(columns=["timestamp", "actor", "action", "evidence_id", "details"])
        self.tabs.addTab(nw, "Notes")
        self.tabs.addTab(self.hist, "Case history (audit log)")
        sp.addWidget(self.tabs)
        sp.setSizes([380, 260])
        lay.addWidget(sp, 1)

    def refresh(self):
        st = self.status.currentText()
        rows = self.cm.list(None if st == "all" else st, self.search.text().strip() or None)
        self.table.set_rows(rows, ["id", "name", "status", "priority", "investigator", "tags", "created_at", "updated_at"])
        self._details()

    def _sel(self):
        r = self.table.current_row()
        return r["id"] if r else None

    def _details(self):
        cid = self._sel() or self.state.case_id
        if not cid:
            self.notes.set_rows([])
            self.hist.set_rows([])
            return
        self.notes.set_rows(self.cm.notes(cid), ["created_at", "author", "content"])
        self.hist.set_rows(self.cm.history(cid), ["timestamp", "actor", "action", "evidence_id", "details"])

    def new(self):
        d = CaseDialog(self, defaults=self.state.settings())
        if d.exec():
            v = d.values()
            try:
                c = self.cm.create(v["name"], v["description"], v["investigator"], v["organization"], v["priority"], v["tags"])
                if v["conclusions"]:
                    self.cm.update(c["id"], conclusions=v["conclusions"])
            except Exception as e:
                return error(self, str(e))
            self.state.set_case(c["id"])
            self.state.data_changed.emit("cases")
            self.notify(f"Created {c['id']}")

    def open_sel(self):
        cid = self._sel()
        if cid:
            self.state.set_case(cid)
            self.main.go("Dashboard")

    def edit(self):
        cid = self._sel()
        if not cid:
            return
        d = CaseDialog(self, self.cm.require(cid))
        if d.exec():
            try:
                v = d.values()
                c = self.cm.require(cid)
                if c["status"] == "archived":
                    v.pop("status")
                self.cm.update(cid, **v)
            except Exception as e:
                return error(self, str(e))
            self.state.data_changed.emit("cases")

    def archive(self):
        cid = self._sel()
        if cid and confirm(self, "Archive", f"Archive {cid}? Archived cases are read-only until reopened."):
            self.cm.archive(cid)
            self.state.data_changed.emit("cases")

    def reopen(self):
        cid = self._sel()
        if cid:
            self.cm.reopen(cid)
            self.state.data_changed.emit("cases")

    def add_note(self):
        cid = self._sel() or self.state.case_id
        text = self.note_edit.toPlainText().strip()
        if not cid or not text:
            return
        self.cm.add_note(cid, text, self.state.settings().get("investigator_name") or "")
        self.note_edit.clear()
        self._details()

    def export(self):
        cid = self._sel()
        if not cid:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export case", f"{cid}.dftcase", "DFT case (*.dftcase)")
        if not path:
            return
        inc = confirm(self, "Include evidence?", "Include copied evidence files in the export?\n(Referenced evidence is never included; "
                                                 "the export may become large.)")
        self.state.tasks.submit(Task(f"Export {cid}", lambda progress=None, cancelled=None: self.cm.export_case(cid, path, inc)),
                                on_done=lambda p: self.notify(f"Exported to {p}"))

    def import_(self):
        path, _ = QFileDialog.getOpenFileName(self, "Import case", "", "DFT case (*.dftcase)")
        if not path:
            return

        def done(cid):
            self.state.data_changed.emit("cases")
            self.notify(f"Imported {cid}")
        self.state.tasks.submit(Task("Import case", lambda progress=None, cancelled=None: self.cm.import_case(path)), on_done=done,
                                on_error=lambda m, tb: error(self, m, tb))
