"""Plugin discovery: built-in modules, user plugin directories and entry points."""
from __future__ import annotations

import importlib
import importlib.metadata
import importlib.util
import logging
import sys
from pathlib import Path

from dft.plugins.base import ForensicModule

log = logging.getLogger(__name__)

BUILTIN_MODULES = [
    "dft.modules.file_forensics.module",
    "dft.modules.disk_forensics.module",
    "dft.modules.memory_forensics.module",
    "dft.modules.malware_analysis.module",
    "dft.modules.network_forensics.module",
    "dft.modules.image_forensics.module",
    "dft.modules.document_forensics.module",
    "dft.modules.windows_forensics.module",
    "dft.modules.linux_forensics.module",
    "dft.modules.browser_forensics.module",
    "dft.modules.mobile_forensics.module",
    "dft.modules.threat_intelligence.module",
    "dft.modules.reverse_engineering.module",
]


class PluginRegistry:
    def __init__(self, extra_dirs: list[str | Path] | None = None):
        self.modules: dict[str, ForensicModule] = {}
        self.sources: dict[str, str] = {}
        self.load_errors: list[dict] = []
        self.extra_dirs = [Path(d) for d in (extra_dirs or [])]
        self.reload()

    def reload(self):
        self.modules.clear()
        self.sources.clear()
        self.load_errors.clear()
        for modname in BUILTIN_MODULES:
            self._load_module(modname, "builtin")
        from dft.core.config import user_plugin_dir
        for d in [user_plugin_dir(), *self.extra_dirs]:
            self._load_dir(d)
        try:
            eps = importlib.metadata.entry_points(group="dft.plugins")
        except Exception:
            eps = []
        for ep in eps:
            try:
                obj = ep.load()
                self._register_obj(obj, f"entrypoint:{ep.name}")
            except Exception as exc:
                self.load_errors.append({"source": f"entrypoint:{ep.name}", "error": str(exc)})

    def _load_module(self, modname: str, source: str):
        try:
            mod = importlib.import_module(modname)
            for obj in getattr(mod, "MODULES", []):
                self._register_obj(obj, source)
        except Exception as exc:
            log.warning("failed to load %s: %s", modname, exc)
            self.load_errors.append({"source": modname, "error": f"{type(exc).__name__}: {exc}"})

    def _load_dir(self, d: Path):
        if not d.is_dir():
            return
        for f in sorted(d.glob("*.py")):
            if f.name.startswith("_"):
                continue
            name = f"dft_user_plugin_{f.stem}"
            try:
                spec = importlib.util.spec_from_file_location(name, f)
                mod = importlib.util.module_from_spec(spec)
                sys.modules[name] = mod
                spec.loader.exec_module(mod)
                for obj in getattr(mod, "MODULES", []):
                    self._register_obj(obj, f"file:{f}")
            except Exception as exc:
                self.load_errors.append({"source": str(f), "error": f"{type(exc).__name__}: {exc}"})

    def _register_obj(self, obj, source: str):
        inst = obj() if isinstance(obj, type) else obj
        if not isinstance(inst, ForensicModule) or not inst.name:
            raise TypeError(f"{obj!r} is not a ForensicModule")
        if inst.name in self.modules:
            self.load_errors.append({"source": source, "error": f"duplicate module name {inst.name} (ignored)"})
            return
        self.modules[inst.name] = inst
        self.sources[inst.name] = source

    def get(self, name: str) -> ForensicModule:
        if name not in self.modules:
            raise KeyError(f"unknown module '{name}'. Available: {', '.join(sorted(self.modules))}")
        return self.modules[name]

    def list(self, category: str | None = None) -> list[ForensicModule]:
        return [m for m in self.modules.values() if category is None or m.category == category]

    def for_input(self, input_type: str) -> list[ForensicModule]:
        return [m for m in self.modules.values() if input_type in m.input_types or "any" in m.input_types]


_REGISTRY: PluginRegistry | None = None


def get_registry(extra_dirs=None, reload: bool = False) -> PluginRegistry:
    global _REGISTRY
    if _REGISTRY is None or reload:
        _REGISTRY = PluginRegistry(extra_dirs)
    return _REGISTRY


def run_module_in_child(module_name: str, target: str, options: dict, work_dir: str | None, evidence: dict,
                        settings: dict, plugin_dirs: list[str], progress=None) -> dict:
    """Entry point executed inside the sandbox child process."""
    reg = get_registry(plugin_dirs)
    mod = reg.get(module_name)
    from dft.plugins.base import AnalysisContext
    ctx = AnalysisContext(target, options, work_dir, evidence, progress, None, settings)
    return mod.execute(ctx).to_dict()
