from __future__ import annotations

from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget


class Workspace(QWidget):
    title = ""
    subtitle = ""
    needs_case = False

    def __init__(self, state, main):
        super().__init__()
        self.state = state
        self.main = main
        self._dirty = True
        state.case_changed.connect(lambda *_: self.mark_dirty())
        state.data_changed.connect(self._on_data)

    # subclasses list which data_changed topics require a refresh
    topics: tuple = ()

    def _on_data(self, topic):
        if not self.topics or topic in self.topics:
            self.mark_dirty()

    def mark_dirty(self):
        self._dirty = True
        if self.isVisible():
            self.activate()

    def activate(self):
        if self._dirty:
            self._dirty = False
            self.refresh()

    def refresh(self):
        pass

    def notify(self, msg, level="info"):
        self.main.toast(msg, level, self.window())

    @staticmethod
    def no_case_label(text="Select or create an investigation first (Investigations page or the case selector above)."):
        l = QLabel(text)
        l.setObjectName("Muted")
        return l


def vbox(widget, margins=(18, 14, 18, 14), spacing=10):
    lay = QVBoxLayout(widget)
    lay.setContentsMargins(*margins)
    lay.setSpacing(spacing)
    return lay
