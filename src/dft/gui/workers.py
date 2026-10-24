"""Background task execution for the GUI (QThreadPool) with progress, cancel and notifications."""
from __future__ import annotations

import threading
import traceback
import uuid

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal


class _Signals(QObject):
    progress = Signal(int, str)
    finished = Signal(object)
    failed = Signal(str, str)


class Task(QRunnable):
    """Runs ``fn(*args, progress=..., cancelled=..., **kwargs)`` in a worker thread."""

    def __init__(self, title: str, fn, *args, pass_progress: bool = True, **kwargs):
        super().__init__()
        self.id = uuid.uuid4().hex[:8]
        self.title = title
        self.fn, self.args, self.kwargs = fn, args, kwargs
        self.pass_progress = pass_progress
        self.signals = _Signals()
        self._cancel = threading.Event()
        self.pct, self.msg, self.state = 0, "queued", "queued"
        self.setAutoDelete(False)

    def cancel(self):
        self._cancel.set()
        self.msg = "cancelling..."

    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def _progress(self, pct, msg=""):
        self.pct, self.msg = (self.pct if pct is None else int(pct)), str(msg)
        self.signals.progress.emit(self.pct, self.msg)

    def run(self):
        self.state = "running"
        try:
            kw = dict(self.kwargs)
            if self.pass_progress:
                kw.update(progress=self._progress, cancelled=self.cancelled)
            res = self.fn(*self.args, **kw)
            self.state = "cancelled" if self.cancelled() else "done"
            self.signals.finished.emit(res)
        except Exception as exc:
            self.state = "failed"
            self.signals.failed.emit(f"{type(exc).__name__}: {exc}", traceback.format_exc())
        finally:
            try:
                from dft.core.app import get_db
                get_db().close()   # close this worker thread's SQLite connection
            except Exception:
                pass


class TaskManager(QObject):
    changed = Signal()
    notify = Signal(str, str)   # level, message

    def __init__(self):
        super().__init__()
        self.pool = QThreadPool.globalInstance()
        self.pool.setMaxThreadCount(max(2, min(6, self.pool.maxThreadCount())))
        self.tasks: dict[str, Task] = {}

    def submit(self, task: Task, on_done=None, on_error=None, quiet: bool = False) -> Task:
        self.tasks[task.id] = task

        def done(res):
            self.changed.emit()
            if not quiet:
                self.notify.emit("info", f"{task.title}: {'cancelled' if task.state == 'cancelled' else 'finished'}")
            if on_done:
                on_done(res)

        def fail(msg, tb):
            self.changed.emit()
            self.notify.emit("error", f"{task.title} failed: {msg}")
            if on_error:
                on_error(msg, tb)

        task.signals.finished.connect(done)
        task.signals.failed.connect(fail)
        task.signals.progress.connect(lambda *_: self.changed.emit())
        self.pool.start(task)
        self.changed.emit()
        return task

    def running(self) -> list[Task]:
        return [t for t in self.tasks.values() if t.state in ("queued", "running")]

    def cancel_all(self):
        for t in self.running():
            t.cancel()

    def wait(self, ms: int = 30000) -> bool:
        return self.pool.waitForDone(ms)
