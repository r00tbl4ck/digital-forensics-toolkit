# Contributing

## Setup

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[full,re,dev]"
./scripts/build_native.sh            # optional
```

## Tests

```bash
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest                  # everything
.venv/bin/python -m pytest -m "not slow"                              # skip Ghidra and other slow tests
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest --cov=dft        # coverage
```

Tests that need an optional engine (Ghidra, Speakeasy, the native library, pytsk3, ...) **skip** when it is missing.

Coverage was 75% at the time of writing: about 85% for the disassembler and VM-sandbox logic, 53% for the memory scanner (its Windows backend can't run on Linux).

Rules for tests:

- **Synthetic data only.** Use the builders in `dft.utils.synthetic_*`, or generate data in the test. Never use real evidence, real malware, or personal data.
- **External tools get a test double** that never touches real systems, for example `tests/fixtures/fake_virsh.py` for libvirt.
- **GUI tests run offscreen** and must not open modal dialogs. Patch `QMessageBox` the way `tests/gui/test_reverse_gui.py` does.

## Never commit

- **Real evidence or samples:** disk or memory images, pcaps, malware, phones, documents from investigations.
- **Personal information** of any kind.
- **API keys, tokens, passwords**, or `.env` files.
- **Databases or case folders:** `dft.sqlite3`, `cases/`, exports, reports from real investigations.

`.gitignore` excludes the usual locations. Check `git status` before every commit anyway.

## Code rules

These match the safety rules in the README:

- Open evidence read-only. Write only under the module's work directory.
- Never execute samples on the host. Dynamic analysis goes through the emulator or the isolation-checked VM sandbox.
- No network access without explicit user approval. Nothing is uploaded automatically.
- Never fabricate output. Report `unavailable`, `partial` or `error` honestly, with the reason.
- Don't document a feature as working until it is implemented **and** tested. If it is untested in a real environment, list it in `docs/LIMITATIONS.md`.

## Adding a module

See [PLUGIN_DEVELOPMENT.md](PLUGIN_DEVELOPMENT.md). A built-in module also needs:
- an entry in `BUILTIN_MODULES` in `src/dft/plugins/registry.py`
- a unit test using synthetic input
