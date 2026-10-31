"""Memory scanner + cheat table engine against a real native process (tests/fixtures/game_target.c)."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

pytest.importorskip("numpy")
FIX = Path(__file__).parents[1] / "fixtures"


@pytest.fixture(scope="session")
def game_bin(tmp_path_factory):
    cc = shutil.which("cc") or shutil.which("gcc")
    if not cc:
        pytest.skip("no C compiler")
    out = tmp_path_factory.mktemp("game") / "game_target"
    subprocess.run([cc, "-O0", "-o", str(out), str(FIX / "game_target.c")], check=True, capture_output=True)
    return out


class Game:
    def __init__(self, path):
        self.p = subprocess.Popen([str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        a = self.p.stdout.readline().split()
        self.g_world, self.world, self.player, self.take_damage = (int(x, 16) for x in a)
        self.health = self.player

    def cmd(self, c):
        self.p.stdin.write(c + "\n")
        self.p.stdin.flush()
        return self.p.stdout.readline().split()

    def close(self):
        self.p.kill()
        self.p.wait()


@pytest.fixture
def game(game_bin):
    g = Game(game_bin)
    from dft.re.memscan import open_process
    try:
        proc = open_process(g.p.pid)
    except PermissionError as exc:
        g.close()
        pytest.skip(f"cannot read child process memory here: {exc}")
    yield g, proc
    proc.close()
    g.close()


def test_scan_next_undo_compare_first_and_pause(game):
    from dft.re.memscan import Scanner
    g, proc = game
    sc = Scanner(proc, "int32", pause=True)
    assert sc.first_scan("exact", 100) >= 1
    g.cmd("hit")                                          # 100 -> 93
    n = sc.next_scan("decreased_by", 7)
    assert g.health in sc.addrs.tolist() and n >= 1
    assert sc.undo() >= n                                 # back to the first-scan results
    sc.next_scan("exact", 93)
    g.cmd("hit")                                          # 86
    sc.next_scan("decreased_by", 14, against="first")     # 100 -> 86 relative to the FIRST scan
    assert g.health in sc.addrs.tolist()


def test_float_rounding_modes_and_range(game):
    from dft.re.memscan import Scanner
    g, proc = game
    speed = g.player + 8
    sc = Scanner(proc, "float", float_mode="rounded")
    sc.first_scan("exact", "2.5")
    assert speed in sc.addrs.tolist()
    sc = Scanner(proc, "float", float_mode="truncated")
    sc.first_scan("exact", "2")                           # 2.5 truncated to 0 decimals is 2
    assert speed in sc.addrs.tolist()
    sc = Scanner(proc, "float", start=speed, stop=speed + 4)
    assert sc.first_scan("exact", "2.5") == 1


def test_modules_and_expressions(game):
    from dft.re.cheat import Resolver, process_ptr_size
    from dft.re.memscan import modules
    g, proc = game
    mods = modules(proc)
    exe = next(m for m in mods if m.name == "game_target")
    assert exe.base <= g.g_world < exe.end
    r = Resolver(proc, process_ptr_size(proc))
    assert r.ptr_size == 8
    off = g.g_world - exe.base
    assert r.eval(f"game_target+{off:X}") == g.g_world
    assert r.eval(f'"game_target"+{off:x}') == g.g_world
    assert r.eval(f"[game_target+{off:X}]") == g.world
    assert r.eval(f"[[game_target+{off:X}]+8]") == g.player       # World.player is at +8
    assert r.eval(f"[[game_target+{off:X}]+8]+4-4") == g.player


def test_table_pointer_freeze_hotkeys_and_patch(game):
    from dft.re.cheat import CheatEngine, CheatTable, Entry, Hotkey
    from dft.re.memscan import modules
    g, proc = game
    exe = next(m for m in modules(proc) if m.name == "game_target")
    hp = Entry("Health", "pointer", f"game_target+{g.g_world - exe.base:X}", ["8", "0"], "int32",
               hotkeys=[Hotkey("F5", "toggle"), Hotkey("Ctrl+G", "set", "999"), Hotkey("F6", "increase", "10")])
    name = Entry("Name", "address", f"{g.player + 24:X}", vtype="string", length=16)
    group = Entry("Player", "group", children=[hp, name])
    t = CheatTable([group])
    eng = CheatEngine(proc, t)
    assert eng.read(hp) == 100 and eng.read(name) == "DFT-hero"
    eng.hotkey(hp, hp.hotkeys[1])                                 # set 999
    assert g.cmd("show")[0] == "999"
    eng.hotkey(hp, hp.hotkeys[2])                                 # +10
    assert g.cmd("show")[0] == "1009"
    eng.hotkey(hp, hp.hotkeys[0])                                 # freeze
    assert hp.active and hp.frozen_value == "1009"
    g.cmd("hit")
    eng.tick()
    assert g.cmd("show")[0] == "1009"
    hp.freeze_mode = "allow_increase"
    eng.write(hp, "1500")
    eng.tick()
    assert hp.frozen_value == "1500"
    eng.set_active(group, False)
    assert not hp.active
    eng.write(name, "Cheater")
    assert g.cmd("show")[3] == "Cheater"
    # code patch: NOP the 'sub' in take_damage so hits stop working
    import capstone as cs
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    code = proc.read(g.take_damage, 64)
    sub = next(i for i in md.disasm(code, g.take_damage) if i.mnemonic == "sub" and "dword ptr" in i.op_str or
               i.mnemonic == "sub" and "edx" in i.op_str)
    patch = Entry("No damage", "patch", f"{sub.address:X}", patch_bytes="90" * sub.size, original_bytes=bytes(sub.bytes).hex(" "))
    t.entries.append(patch)
    before = int(g.cmd("show")[0])
    eng.set_active(patch, True)
    assert int(g.cmd("hit")[0]) == before
    eng.set_active(patch, False)
    assert int(g.cmd("hit")[0]) == before - 7


def test_save_load_and_ce_roundtrip(tmp_path):
    from dft.re.cheat import CheatTable, Entry, Hotkey, export_ct, import_ct
    t = CheatTable([Entry("Grp", "group", children=[
        Entry("HP", "pointer", "game.exe+1A2B", ["10", "8", "4"], "int32", hotkeys=[Hotkey("Ctrl+Shift+H", "set", "100")]),
        Entry("Speed", "address", "7FF600001000", vtype="float")])], process="game.exe", ptr_size=8)
    p = tmp_path / "t.dftct"
    t.save(p)
    t2 = CheatTable.load(p)
    assert t2.entries[0].children[0].offsets == ["10", "8", "4"] and t2.entries[0].children[0].hotkeys[0].keys == "Ctrl+Shift+H"
    ct = export_ct(t)
    assert "<Offset>4</Offset>" in ct.split("<Offsets>")[1].split("</Offsets>")[0].split("\n")[1]   # CE order: last first
    t3 = import_ct(ct)
    hp = t3.entries[0].children[0]
    assert hp.kind == "pointer" and hp.offsets == ["10", "8", "4"] and hp.vtype == "int32"
    assert hp.hotkeys[0].keys == "Ctrl+Shift+H" and hp.hotkeys[0].action == "set" and hp.hotkeys[0].value == "100"


def test_import_real_cheat_engine_xml():
    from dft.re.cheat import import_ct
    xml = """<?xml version="1.0" encoding="utf-8"?>
<CheatTable CheatEngineTableVersion="42">
  <CheatEntries>
    <CheatEntry><ID>1</ID><Description>"Infinite ammo"</Description><VariableType>Auto Assembler Script</VariableType>
      <AssemblerScript>[ENABLE]
aobscanmodule(ammo,game.exe,89 46 10 8B)
[DISABLE]</AssemblerScript></CheatEntry>
    <CheatEntry><ID>2</ID><Description>"Money"</Description><ShowAsSigned>0</ShowAsSigned><VariableType>4 Bytes</VariableType>
      <Address>"game.exe"+00123450</Address><Offsets><Offset>2C</Offset><Offset>18</Offset></Offsets>
      <Hotkeys><Hotkey><Action>Increase Value</Action><Keys><Key>17</Key><Key>107</Key></Keys><Value>1000</Value><ID>0</ID></Hotkey></Hotkeys>
    </CheatEntry>
  </CheatEntries>
</CheatTable>"""
    t = import_ct(xml)
    assert t.entries[0].kind == "unsupported_script" and "aobscanmodule" in t.entries[0].script
    m = t.entries[1]
    assert m.description == "Money" and m.offsets == ["18", "2C"] and m.address == '"game.exe"+00123450'
    assert m.hotkeys[0].keys == "Ctrl++" and m.hotkeys[0].action == "increase" and m.hotkeys[0].value == "1000"


def test_pointer_scan_finds_static_chain_and_survives_restart(game_bin):
    from dft.re.memscan import modules, open_process
    from dft.re.pointerscan import PointerMap, rescan
    g1 = Game(game_bin)
    try:
        p1 = open_process(g1.p.pid)
        pm = PointerMap(p1, 8).build()
        paths = pm.scan(g1.health, max_level=3, max_offset=0x100)
        exe = next(m for m in modules(p1) if m.name == "game_target")
        want = ("game_target", g1.g_world - exe.base, [8, 0])
        assert any((p.module, p.base_offset, p.offsets) == want for p in paths), [p.text() for p in paths[:10]]
        p1.close()
    finally:
        g1.close()
    g2 = Game(game_bin)                                   # new process: ASLR moves everything
    try:
        p2 = open_process(g2.p.pid)
        kept = rescan(p2, paths, 8, address=g2.health)
        assert kept and any((p.module, p.offsets) == ("game_target", [8, 0]) for p in kept)
        p2.close()
    finally:
        g2.close()


def test_find_what_writes_with_hardware_breakpoint(game):
    from dft.re.watch import Watcher, supported
    ok, why = supported()
    if not ok:
        pytest.skip(why)
    g, proc = game
    w = Watcher(proc, g.health, 4, "write")
    try:
        w.start()
    except Exception as exc:
        pytest.skip(f"ptrace not permitted here: {exc}")
    try:
        g.cmd("hit")
        g.cmd("hit")
        g.cmd("heal")
        g.cmd("gold")                                    # writes gold, not health: must not be reported
        import time
        time.sleep(0.2)
    finally:
        w.stop()
    hits = w.hits()
    assert w.error is None, w.error
    dmg = [h for h in hits if g.take_damage <= h.address < g.take_damage + 64]
    assert dmg and dmg[0].count == 2 and "[" in dmg[0].instruction, [h.row() for h in hits]
    assert sum(h.count for h in hits) == 3                # two hits + one heal
    assert g.cmd("hit")[0] == "93"                        # detached cleanly: the game keeps running (100 - 7)


def test_find_base_address_without_restart(game):
    import threading
    import time
    from dft.re.basefinder import find_base
    from dft.re.memscan import modules
    g, proc = game
    off = g.g_world - next(m for m in modules(proc) if m.name == "game_target").base
    stop = threading.Event()

    def play():                                   # the "player" keeps using health while the finder watches
        while not stop.is_set():
            g.cmd("hit")
            g.cmd("heal")
            time.sleep(0.1)
    t = threading.Thread(target=play, daemon=True)
    t.start()
    try:
        res = find_base(proc, g.health, 8, 4, max_level=4, watch_seconds=1.0, validate_seconds=0.5)
    finally:
        stop.set()
        t.join()
    best = res[0]
    assert (best.module, best.offset, best.path.offsets) == ("game_target", off, [8, 0])
    assert best.code_confirmed and best.checks > 0
    # gold: no code help; the heap-adjacency chain [g_world]+24 must not win
    gold = find_base(proc, g.health + 4, 8, 4, max_level=4, validate_seconds=0)
    assert gold[0].path.offsets == [8, 4]
    assert any("heap block" in "".join(r.notes) for r in gold)
    # a value stored in the executable itself is reported as static
    st = find_base(proc, g.g_world, 8, 8)
    assert st[0].path is None and st[0].expression == f'"game_target"+{off:X}'
