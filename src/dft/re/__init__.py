"""Reverse-engineering engines: disassembly, decompilation, payload extraction,
emulation, VM sandboxing, debugging and process-memory scanning.

Nothing in this package executes a sample on the analyst's host. Dynamic
analysis runs either inside a CPU emulator (no native execution) or inside a
disposable virtual machine whose isolation is checked before every run.
"""
