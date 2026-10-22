"""Plugin API.

Every forensic engine - built-in or third-party - is a :class:`ForensicModule`.
A module declares its inputs, outputs, dependencies, version and options,
and implements :meth:`ForensicModule.run`, returning a
:class:`~dft.models.result.ModuleResult`.

See ``docs/PLUGIN_DEVELOPMENT.md`` for a walkthrough.
"""
from __future__ import annotations

import importlib
import importlib.metadata
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from dft.models.result import ModuleResult

INPUT_TYPES = ("file", "directory", "disk_image", "memory_dump", "network_capture", "executable", "image",
               "document", "windows_artifact", "log_file", "browser_db", "mobile_backup", "any")
OUTPUT_TYPES = ("findings", "tables", "timeline", "iocs", "artifacts")


@dataclass
class Dependency:
    name: str                 # import name or executable
    kind: str = "python"      # python | executable
    required: bool = True
    package: str = ""         # pip / distro package hint
    purpose: str = ""

    def check(self) -> dict:
        if self.kind == "python":
            try:
                mod = importlib.import_module(self.name)
                ver = getattr(mod, "__version__", None)
                if ver is None:
                    try:
                        ver = importlib.metadata.version(self.package or self.name)
                    except Exception:
                        ver = "installed"
                return {"name": self.name, "ok": True, "version": str(ver), "required": self.required}
            except Exception as exc:
                return {"name": self.name, "ok": False, "error": f"{type(exc).__name__}: {exc}", "required": self.required,
                        "install": f"pip install {self.package or self.name}"}
        path = shutil.which(self.name)
        return {"name": self.name, "ok": bool(path), "version": path or "", "required": self.required,
                "install": self.package or f"install '{self.name}' and ensure it is on PATH"}


@dataclass
class Option:
    name: str
    type: str = "str"         # str | int | bool | choice | path | float
    default: object = None
    help: str = ""
    choices: list = field(default_factory=list)


class AnalysisContext:
    """What a module receives at run time."""

    def __init__(self, target: str | Path, options: dict | None = None, work_dir: str | Path | None = None,
                 evidence: dict | None = None, progress=None, cancelled=None, settings: dict | None = None):
        self.target = Path(target)
        self.options = options or {}
        self.work_dir = Path(work_dir) if work_dir else None
        self.evidence = evidence or {}
        self._progress = progress
        self._cancelled = cancelled
        self.settings = settings or {}

    def progress(self, pct: int, msg: str = ""):
        if self._progress:
            self._progress(max(0, min(100, int(pct))), msg)

    def cancelled(self) -> bool:
        return bool(self._cancelled and self._cancelled())

    def check_cancel(self):
        if self.cancelled():
            from dft.core.errors import AnalysisCancelled
            raise AnalysisCancelled("cancelled")

    def opt(self, name, default=None):
        return self.options.get(name, default)

    @property
    def source_tz(self):
        from dft.core.timeutil import get_zone
        return get_zone(self.evidence.get("source_timezone") or self.options.get("source_timezone"))

    def out_dir(self, sub: str) -> Path:
        base = self.work_dir or Path.cwd() / "dft_work"
        d = base / sub
        d.mkdir(parents=True, exist_ok=True)
        return d


class ForensicModule:
    name: str = ""
    title: str = ""
    version: str = "1.0.0"
    category: str = "general"
    description: str = ""
    author: str = "DFT"
    input_types: tuple = ("file",)
    output_types: tuple = ("findings", "tables")
    dependencies: tuple = ()
    options: tuple = ()
    sandbox: bool = True          # run inside the resource-limited parser sandbox
    needs_network: bool = False

    def dependency_status(self) -> list[dict]:
        return [d.check() for d in self.dependencies]

    def available(self) -> bool:
        return all(s["ok"] for s in self.dependency_status() if s["required"])

    def accepts(self, path: Path) -> bool:  # override for smarter routing
        return True

    def tool_versions(self) -> dict:
        out = {f"dft.{self.name}": self.version}
        for s in self.dependency_status():
            if s["ok"]:
                out[s["name"]] = s.get("version", "")
        return out

    def default_options(self) -> dict:
        return {o.name: o.default for o in self.options}

    def execute(self, ctx: AnalysisContext) -> ModuleResult:
        """Run the module, converting parser failures into an honest error result.

        Cancellation propagates. Any other exception (malformed or hostile input,
        missing optional tool, bug) yields ``status='error'`` with the exception
        recorded - never partial results presented as complete.
        """
        from dft.core.errors import AnalysisCancelled
        try:
            return self.run(ctx).finish()
        except AnalysisCancelled:
            raise
        except MemoryError:
            r = self.new_result(ctx)
            r.status = "error"
            r.errors.append("MemoryError: input exceeded the memory available to the parser")
            return r.finish()
        except Exception as exc:
            import traceback
            r = self.new_result(ctx)
            r.status = "error"
            r.errors.append(f"{type(exc).__name__}: {exc}")
            r.warnings.append("parser traceback: " + "".join(traceback.format_exception(exc))[-3000:])
            r.add_finding("Analysis failed", f"{self.name} could not process this input: {type(exc).__name__}: {exc}. "
                          "The input may be malformed, truncated, encrypted or of an unsupported variant. No results were produced.",
                          "info", "observed")
            return r.finish()

    def new_result(self, ctx: AnalysisContext) -> ModuleResult:
        opts = self.default_options()
        opts.update(ctx.options)
        ctx.options = opts
        r = ModuleResult(self.name, self.version, str(ctx.target), options=opts,
                         tool_versions=self.tool_versions(),
                         max_rows=int(ctx.settings.get("max_table_rows", 200000)))
        return r

    def run(self, ctx: AnalysisContext) -> ModuleResult:  # pragma: no cover - abstract
        raise NotImplementedError

    def describe(self) -> dict:
        return {"name": self.name, "title": self.title, "version": self.version, "category": self.category,
                "description": self.description, "author": self.author, "input_types": list(self.input_types),
                "output_types": list(self.output_types), "sandbox": self.sandbox,
                "options": [o.__dict__ for o in self.options], "dependencies": self.dependency_status(),
                "available": self.available()}
