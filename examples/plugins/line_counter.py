"""Example DFT plugin: counts lines and flags very long ones.

Copy this file into your user plugin folder (shown under Settings, usually
~/.local/share/dft/plugins/) or add its folder under Settings -> Extra plugin
folders, then restart DFT or press Reload in the Plugins page.
"""
from dft.plugins.base import AnalysisContext, ForensicModule, Option


class LineCounter(ForensicModule):
    name = "example.lines"
    title = "Line counter (example)"
    category = "file"
    description = "Counts lines in a text file and reports lines longer than a threshold."
    input_types = ("file", "log_file")
    options = (Option("max_length", "int", 500, "flag lines longer than this many characters"),)

    def run(self, ctx: AnalysisContext):
        res = self.new_result(ctx)
        limit = int(ctx.opt("max_length", 500))
        long_lines = []
        total = 0
        with open(ctx.target, "rb") as fh:                 # read-only: never modify evidence
            for n, raw in enumerate(fh, 1):
                total = n
                if len(raw) > limit:
                    long_lines.append({"line": n, "length": len(raw), "preview": raw[:80].decode("utf-8", "replace")})
                if n % 10000 == 0:
                    ctx.check_cancel()
        res.summary["lines"] = total
        res.add_table("long_lines", long_lines, ["line", "length", "preview"])
        if long_lines:
            res.add_finding(f"{len(long_lines)} line(s) longer than {limit} characters", severity="low", kind="observed",
                            count=len(long_lines))
        return res


MODULES = [LineCounter]
