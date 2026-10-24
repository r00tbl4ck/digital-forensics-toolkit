# Writing a DFT plugin

A plugin is a Python file that defines one or more `ForensicModule` subclasses and lists them in `MODULES`. A complete working example is in [`examples/plugins/line_counter.py`](../examples/plugins/line_counter.py), and the test suite loads and runs it.

## Where plugins are loaded from

1. **The user plugin folder.** It is shown in *Settings*, usually `~/.local/share/dft/plugins/`. Every `*.py` file not starting with `_` is loaded.
2. **Extra folders** listed in *Settings → Extra plugin folders*.
3. **Installed packages** that declare an entry point:
   ```toml
   [project.entry-points."dft.plugins"]
   mytool = "my_package.dft_plugin:MyModule"
   ```

After adding a plugin, use *Plugins → Reload* or restart. Load errors are listed on the Plugins page and in `dft info`. A broken plugin never stops the others from loading.

## Minimal module

```python
from dft.plugins.base import AnalysisContext, Dependency, ForensicModule, Option


class MyModule(ForensicModule):
    name = "vendor.thing"              # unique, dotted
    title = "Thing analyser"
    version = "1.0.0"
    category = "file"                  # decides which GUI page lists it
    description = "What it does, in one sentence."
    input_types = ("file",)            # see dft.plugins.base.INPUT_TYPES
    dependencies = (Dependency("somelib", "python", required=True, package="somelib"),)
    options = (Option("depth", "int", 3, "how deep to look"),)
    sandbox = True                     # run in the resource-limited child process (default)

    def run(self, ctx: AnalysisContext):
        res = self.new_result(ctx)     # fills module, version, options, tool versions
        data = ctx.target.read_bytes() # ctx.target is a Path; open evidence READ-ONLY
        ctx.progress(50, "parsing")
        ctx.check_cancel()
        res.summary["size"] = len(data)
        res.add_table("records", [{"offset": 0, "value": "..."}], ["offset", "value"])
        res.add_finding("Something notable", "Details and why it matters.", severity="medium", kind="observed")
        res.add_ioc("domain", "example.org", "found in record 3")
        return res


MODULES = [MyModule]
```

## The result object

| Method | Use |
|---|---|
| `res.add_finding(title, description, severity, kind, **data)` | `severity`: info/low/medium/high/critical. `kind`: **observed** (seen directly), **extracted** (parsed from data), **interpretation** (an inference), **conclusion** (an examiner-level statement; use sparingly). |
| `res.add_table(name, rows, columns)` | Tabular output, shown in the GUI and exported in reports. |
| `res.add_event(stamp, source, artifact, event_type, description, ...)` | Timeline events. Use `dft.core.timeutil` to build `Stamp`s with a correct timezone. |
| `res.add_ioc(type, value, context)` | Indicators: ipv4, ipv6, domain, url, email, md5, sha1, sha256, file_path, registry_key, mutex, ... |
| `res.artifacts.append({...})` | Files the module wrote under `ctx.out_dir("name")`. |
| `res.status` / `res.errors` / `res.warnings` | Set `partial` or `unavailable` honestly, with the reason in `errors` or `warnings`. |

## Rules every module must follow

- **Never modify the input.** Open it read-only and write output only under `ctx.out_dir(...)`.
- **Never invent results.**
  - If a dependency is missing, report `unavailable`.
  - If parsing fails, let the exception propagate; `execute()` turns it into an `error` result.
  - If only part of the input was processed, say so.
- **No network access by default.** The sandbox blocks Python sockets. A module that genuinely needs the network must set `needs_network = True` and `sandbox = False`, and must ask the user before sending anything.
- **Never execute the input.**
- **Check for cancellation** with `ctx.check_cancel()` in long loops.
- **Respect limits:** `ctx.settings["max_table_rows"]` is applied automatically, but avoid building huge lists in memory.

## Testing a plugin

```python
from dft.plugins.base import AnalysisContext
from my_plugin import MyModule

res = MyModule().execute(AnalysisContext("sample.bin", {"depth": 2}, "/tmp/work"))
assert res.status == "ok"
```

To try it without a case: `dft quick vendor.thing ./sample.bin --opt depth=2`
