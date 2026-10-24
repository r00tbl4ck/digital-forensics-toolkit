#!/usr/bin/env python3
"""Write the synthetic (harmless, invented) sample evidence set.

    python scripts/generate_sample_data.py [output_dir]

Equivalent to ``dft samples <dir>``. No real evidence or personal data is used.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dft.utils.sample_data import generate  # noqa: E402

out = Path(sys.argv[1] if len(sys.argv) > 1 else "sample_data")
out.mkdir(parents=True, exist_ok=True)
paths = generate(out)
for name, p in sorted(paths.items()):
    print(f"{name:<28} {p}")
print(f"{len(paths)} synthetic samples written to {out}")
