"""Shared application state for the GUI."""
from __future__ import annotations

from PySide6.QtCore import QObject, Signal

from dft.core.app import get_db, settings
from dft.gui.workers import TaskManager


class AppState(QObject):
    case_changed = Signal(object)      # case id or None
    data_changed = Signal(str)         # what changed: cases, evidence, analyses, reports, settings, iocs, timeline

    def __init__(self):
        super().__init__()
        self.db = get_db()
        self.tasks = TaskManager()
        self.case_id: str | None = self.db.get_setting("gui_last_case") or None
        if self.case_id and not self.db.q1("SELECT 1 FROM cases WHERE id=?", (self.case_id,)):
            self.case_id = None
        self._registry = None

    @property
    def registry(self):
        if self._registry is None:
            from dft.plugins.registry import get_registry
            self._registry = get_registry(self.settings().get("plugin_dirs") or [])
        return self._registry

    def reload_plugins(self):
        from dft.plugins.registry import get_registry
        self._registry = get_registry(self.settings().get("plugin_dirs") or [], reload=True)
        self.data_changed.emit("plugins")

    def settings(self) -> dict:
        return settings(self.db)

    def set_case(self, case_id: str | None):
        if case_id == self.case_id:
            return
        self.case_id = case_id
        self.db.set_setting("gui_last_case", case_id or "")
        self.case_changed.emit(case_id)

    def case(self) -> dict | None:
        if not self.case_id:
            return None
        r = self.db.q1("SELECT * FROM cases WHERE id=?", (self.case_id,))
        return dict(r) if r else None
