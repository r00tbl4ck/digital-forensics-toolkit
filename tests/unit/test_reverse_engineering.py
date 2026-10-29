"""Reverse engineering: disassembler, payload extraction, emulation, VM sandbox (with a virsh test double)."""
import json
import os
import struct
import sys
from pathlib import Path

import pytest

from dft.plugins.base import AnalysisContext
from dft.plugins.registry import get_registry
from dft.utils.synthetic_files import BEHAVIOUR_STRINGS, make_behaviour_pe, make_pe

FAKE = Path(__file__).parent.parent / "fixtures" / "fake_virsh.py"


def run(name, target, tmp_path, settings=None, **opts):
    return get_registry().get(name).execute(AnalysisContext(target, opts, tmp_path / "work", settings=settings or {}))


@pytest.fixture
def beh(tmp_path):
    p = tmp_path / "beh.exe"
    p.write_bytes(make_behaviour_pe())
    return p


# ---------------------------------------------------------------- disassembler
def test_disassembler_resolves_imports_and_strings(beh):
    from dft.re.binary import load
    from dft.re.disasm import Disassembler
    b = load(beh)
    assert b.format == "PE" and b.arch == "x86" and b.entry == 0x401000
    d = Disassembler(b).analyze()
    f = d.functions[0x401000]
    assert {a.split("!")[-1] for a in f.api_calls} >= {"CreateMutexA", "CreateFileA", "RegSetValueExA", "InternetOpenUrlA"}
    comments = " ".join(i.comment for i in d.listing(f))
    assert "KERNEL32.dll!CreateFileA" in comments and BEHAVIOUR_STRINGS["url"].decode() in comments
    last = d.listing(f)[-1]
    assert "ExitProcess" in last.comment                       # no-return call ends the function
    assert any(site for site, fn, k in d.xrefs["WININET.dll!InternetOpenUrlA"] if fn == 0x401000)


def test_cfg_blocks_and_branches():
    from dft.re.binary import Binary, Section
    from dft.re.disasm import Disassembler
    # x86: cmp eax,1 ; je +2 ; inc eax ; nop ; ret   -> 3 blocks, diamond-ish edges
    code = bytes.fromhex("83f801" "7401" "40" "90" "c3")
    b = Binary("mem", "raw", "x86", 0x1000, 0x1000, [Section("t", 0x1000, len(code), code, True)])
    d = Disassembler(b, prologue_scan=False).analyze()
    f = d.functions[0x1000]
    assert sorted(f.blocks) == [0x1000, 0x1005, 0x1006]
    assert sorted(f.blocks[0x1000].succs) == [0x1005, 0x1006]
    assert f.blocks[0x1005].succs == [0x1006]


@pytest.mark.skipif(not os.path.exists("/usr/bin/ls"), reason="needs an ELF binary")
def test_elf_plt_calls_named():
    from dft.re.binary import load
    from dft.re.disasm import Disassembler
    d = Disassembler(load("/usr/bin/ls")).analyze()
    apis = {a for f in d.functions.values() for a in f.api_calls}
    assert len(d.functions) > 20 and ("malloc" in apis or "strlen" in apis or "free" in apis)


def test_garbage_input_falls_back_to_raw(tmp_path):
    from dft.re.binary import load
    p = tmp_path / "bad.exe"
    p.write_bytes(b"MZ" + os.urandom(500))
    b = load(p)
    assert b.format == "raw" and b.warnings


# ---------------------------------------------------------------- payload extraction
def test_extracts_nested_xor_and_zip_payloads(tmp_path):
    import io
    import zipfile
    from dft.re.extract import Extractor
    inner = make_pe(timestamp=0x11111111)
    xored = bytes(c ^ 0x5A for c in make_pe(timestamp=0x22222222))
    zb = io.BytesIO()
    with zipfile.ZipFile(zb, "w") as z:
        z.writestr("tools/dropper.exe", make_pe(timestamp=0x33333333))
        z.writestr("readme.txt", "hello")
    outer = make_pe(extra_strings=b"\x00" * 64 + inner + b"\x00" * 99 + xored + b"\x00" * 7 + zb.getvalue())
    p = tmp_path / "outer.exe"
    p.write_bytes(outer)
    ps = Extractor(tmp_path / "out").run(p)
    kinds = [(x.kind, x.depth) for x in ps]
    assert ("embedded_pe", 1) in kinds and ("xor_pe", 1) in kinds
    xp = next(x for x in ps if x.kind == "xor_pe")
    assert "0x5a" in xp.note and Path(xp.path).read_bytes()[:2] == b"MZ"
    members = {x.note for x in ps if x.kind == "zip_member"}
    assert "tools/dropper.exe" in members and "readme.txt" in members
    for x in ps[1:]:
        if x.path:
            assert not os.access(x.path, os.W_OK) or os.geteuid() == 0     # written read-only


def test_encrypted_zip_listed_not_opened_without_password(tmp_path):
    from dft.re.extract import Extractor
    # build a ZipCrypto-flagged local header + central directory by hand (content irrelevant: never decrypted)
    name = b"secret/payload.exe"
    body = os.urandom(64)
    lh = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 20, 1, 0, 0, 0, 0, len(body), 64, len(name), 0) + name + body
    cd = struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, 20, 1, 0, 0, 0, 0, len(body), 64, len(name), 0, 0, 0, 0, 0, 0) + name
    eocd = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 1, 1, len(cd), len(lh), 0)
    p = tmp_path / "c.bin"
    p.write_bytes(b"\x00" * 100 + lh + cd + eocd)
    ps = Extractor(tmp_path / "o").run(p)
    enc = [x for x in ps if x.type == "encrypted"]
    assert enc and "secret/payload.exe" in enc[0].note and not enc[0].path


def test_truncated_zip_lists_local_headers(tmp_path):
    import io
    import zipfile
    from dft.re.extract import Extractor
    zb = io.BytesIO()
    with zipfile.ZipFile(zb, "w", zipfile.ZIP_STORED) as z:
        z.writestr("a/one.txt", "1" * 3000)
        z.writestr("a/two.txt", "2" * 3000)
    data = zb.getvalue()
    p = tmp_path / "t.bin"
    p.write_bytes(b"junk" * 10 + data[: len(data) - 200])       # central directory cut off
    ps = Extractor(tmp_path / "o").run(p)
    assert any(x.type == "ZIP archive (incomplete)" for x in ps)
    assert {"a/one.txt", "a/two.txt"} <= {x.note.split(" (")[0] for x in ps if x.kind == "zip_member"}


def test_re_static_module(beh, tmp_path):
    r = run("re.static", beh, tmp_path)
    assert r.status == "ok" and r.summary["functions"] >= 1
    groups = {f.data.get("group") for f in r.findings if f.title.startswith("Code using")}
    assert {"persistence", "network", "execution"} <= groups
    assert any(row["api"].endswith("RegSetValueExA") for row in r.table("api_xrefs").rows)
    assert any(i.ioc_type == "url" and "dft-test.example.org" in i.value for i in r.iocs)


# ---------------------------------------------------------------- emulation
def test_emulation_mode_records_behaviour(beh, tmp_path):
    pytest.importorskip("speakeasy")
    r = run("dynamic.analyze", beh, tmp_path, mode="emulation", timeout=30)
    t = {f.title for f in r.findings}
    assert {"Persistence via registry", "Child process creation", "Network activity", "Mutex names", "Emulation environment"} <= t
    iocs = {(i.ioc_type, i.value) for i in r.iocs}
    assert ("domain", "beacon.dft-test.example.org") in iocs and ("mutex", "Global\\DFT-Test-Mutex") in iocs
    dropped = r.table("dropped_files").rows
    assert dropped and Path(dropped[0]["file"]).read_bytes() == BEHAVIOUR_STRINGS["cmd"]
    assert r.summary["mode"] == "emulation"


def test_emulation_reports_early_stop(tmp_path):
    pytest.importorskip("speakeasy")
    p = tmp_path / "sc.bin"
    p.write_bytes(b"\x90\x90\x0f\x0b")              # nop nop ud2 -> invalid instruction
    r = run("dynamic.analyze", p, tmp_path, mode="emulation", shellcode_arch="x86", timeout=10)
    assert r.status == "partial" and "Emulation incomplete" in {f.title for f in r.findings}


def test_behaviour_rules_pure():
    from dft.re.behaviour import assess
    ev = lambda cat, event, target="", api=None, value="", **d: {"seq": 0, "category": cat, "event": event, "api": api,
                                                                    "target": target, "value": value, "details": d}
    events = [ev("process", "process_create", "vssadmin delete shadows /all /quiet"),
              ev("api", "api", api="advapi32.CryptEncrypt"), ev("api", "api", api="kernel32.FindFirstFileW"),
              ev("memory", "thread_inject", "explorer.exe"), ev("api", "api", api="kernel32.WriteProcessMemory"),
              ev("file", "file_write", "C:\\Users\\x\\AppData\\Roaming\\svc.exe")]
    t = {f["title"]: f["severity"] for f in assess(events)}
    assert t["Suspicious command execution"] == "high" and t["Ransomware-like behaviour"] == "high"
    assert t["Process injection behaviour"] == "critical" and t["Writes executable files"] == "high"


# ---------------------------------------------------------------- VM sandbox (test double)
@pytest.fixture
def fake_virsh(tmp_path, monkeypatch):
    state = tmp_path / "virsh_state.json"
    wrapper = tmp_path / "virsh"
    wrapper.write_text(f"#!/bin/sh\nexec '{sys.executable}' '{FAKE}' \"$@\"\n")
    wrapper.chmod(0o755)
    monkeypatch.setenv("FAKE_VIRSH_STATE", str(state))
    settings = {"vm_domain": "sandbox", "vm_snapshot": "clean base", "vm_virsh_path": str(wrapper), "vm_run_seconds": 1}
    return settings, state


def test_vm_mode_end_to_end_with_test_double(beh, tmp_path, fake_virsh):
    settings, state = fake_virsh
    r = run("dynamic.analyze", beh, tmp_path, settings, mode="vm")
    calls = json.loads(state.read_text())["calls"]
    reverts = [c for c in calls if c[0] == "snapshot-revert"]
    assert len(reverts) == 2                                  # clean start and revert afterwards
    t = {f.title for f in r.findings}
    assert {"VM execution", "Suspicious command execution", "Persistence via registry", "Service created", "Writes executable files",
            "Network activity"} <= t, t
    files = {row["target"] for row in r.table("file").rows}
    assert "C:\\Users\\bob\\noise.txt" not in files            # events outside the sample's process tree are excluded
    assert "C:\\Users\\bob\\Documents\\report.docx" in files   # modified file found by the state diff
    dropped = r.table("dropped_files").rows
    assert dropped and Path(dropped[0]["file"]).read_bytes() == b"MZ-dropped!!"
    assert ("domain", "c2.dft-test.example.net") in {(i.ioc_type, i.value) for i in r.iocs}
    assert any(e.ts_utc and e.ts_utc.startswith("2026-12-17T10:00") for e in r.events)


def test_vm_mode_refuses_unisolated_network(beh, tmp_path, fake_virsh, monkeypatch):
    settings, state = fake_virsh
    monkeypatch.setenv("FAKE_VIRSH_NETWORK", "<network><name>default</name><forward mode='nat'/></network>")
    r = run("dynamic.analyze", beh, tmp_path, settings, mode="vm")
    assert r.status == "unavailable" and "VM sandbox not ready" in {f.title for f in r.findings}
    calls = json.loads(state.read_text())["calls"]
    assert not any(c[0] in ("snapshot-revert", "agent") for c in calls)       # nothing started, nothing copied
    rows = {x["check"]: x["result"] for x in r.table("vm_readiness").rows}
    assert rows["network isolation"] == "FAIL"


def test_vm_mode_unconfigured(beh, tmp_path):
    r = run("dynamic.analyze", beh, tmp_path, {}, mode="vm")
    assert r.status == "unavailable" and not r.table("behaviour")


def test_isolated_network_definition_has_no_forward_or_host_ip():
    from dft.re.vmsandbox import isolated_network_xml
    x = isolated_network_xml()
    assert "<forward" not in x and "<ip" not in x


def test_example_plugin_loads_and_runs(dft_home, tmp_path):
    from pathlib import Path
    from dft.plugins.base import AnalysisContext
    from dft.plugins.registry import PluginRegistry
    ex = Path(__file__).parents[2] / "examples" / "plugins"
    reg = PluginRegistry([ex])
    assert "example.lines" in reg.modules, reg.load_errors
    f = tmp_path / "log.txt"
    f.write_text("short\n" + "x" * 900 + "\nend\n")
    res = reg.get("example.lines").execute(AnalysisContext(f, {"max_length": 100}, tmp_path / "w"))
    assert res.status == "ok" and res.summary["lines"] == 3
    assert any("longer than 100" in x.title for x in res.findings)


@pytest.mark.slow
def test_ghidra_headless_decompile(dft_home, tmp_path):
    from dft.re import ghidra
    if not ghidra.find_ghidra({}):
        pytest.skip("Ghidra not installed")
    import shutil
    src = shutil.which("true")
    if not src:
        pytest.skip("no small ELF available")
    res = ghidra.analyze(src, {}, max_functions=5, timeout=900)
    assert res["functions"] and res["meta"].get("language")
    assert any(f.get("c") for f in res["functions"])
    again = ghidra.analyze(src, {}, max_functions=5, timeout=900)
    assert again["cached"]
    entry = next(f["entry"] for f in res["functions"] if not f.get("external") and not f.get("thunk"))
    out = ghidra.decompile(res["sha256"], [entry], {}, timeout=900)
    assert out and out[0]["entry"] == entry and out[0].get("c")


def test_guest_write_chunks_fit_in_one_command_line_argument():
    """virsh receives each chunk as one argv entry; Linux limits a single argument to 128 KiB."""
    import json as _json
    from dft.re.vmsandbox import Guest, VMConfig, Virsh
    sent = []

    class V(Virsh):
        def agent(self, cmd, args=None, timeout=60):
            sent.append(len(_json.dumps({"execute": cmd, "arguments": args or {}})))
            return {"guest-file-open": 7}.get(cmd, {})
    Guest(V(VMConfig.from_settings({"vm_domain": "x", "vm_snapshot": "y"}))).write("C:\\a.bin", os.urandom(3 * 1024 * 1024))
    assert len(sent) > 3 and max(sent) < 128 * 1024


def test_vm_noise_classification():
    from dft.re.behaviour import iocs
    from dft.re.vmsandbox import classify_noise
    mk = lambda c, e, t: {"category": c, "event": e, "target": t, "details": {}, "api": None}
    ev = classify_noise([
        mk("file", "file_modify", r"C:\Users\S\AppData\Local\Packages\Microsoft.Windows.Search_cw5n1h2txyewy\AppData\Indexed DB\edb.log"),
        mk("file", "file_create", r"C:\Users\Public\note.txt"),
        mk("process", "process_create", r'"C:\Program Files\Qemu-ga\gspawn-win64-helper.exe" 4 5 C:\dft\s.exe'),
        mk("process", "process_running", r'"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe" /svc'),
        mk("process", "process_create", "cmd.exe /c whoami")])
    assert [e["category"] for e in ev] == ["other", "file", "other", "other", "process"]
    vals = {i["value"] for i in iocs(ev)}
    assert vals == {r"C:\Users\Public\note.txt", "cmd.exe /c whoami"}


def test_sysmon_orphan_dns_event_matched_by_pid(tmp_path):
    from dft.re.vmsandbox import parse_sysmon
    ns = "http://schemas.microsoft.com/win/2004/08/events/event"

    def ev(eid, **d):
        data = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in d.items())
        return (f"<Event xmlns='{ns}'><System><EventID>{eid}</EventID><TimeCreated SystemTime='2026-01-01T00:00:00Z'/></System>"
                f"<EventData>{data}</EventData></Event>")
    zero = "{00000000-0000-0000-0000-000000000000}"
    xml = "<Events>" + ev(1, ProcessGuid="{A}", ProcessId="5888", Image="C:\\dft\\s.exe", CommandLine="C:\\dft\\s.exe",
                          ParentProcessGuid="{P}") \
        + ev(22, ProcessGuid=zero, ProcessId="5888", QueryName="c2.example.org", Image="&lt;unknown process&gt;") \
        + ev(22, ProcessGuid=zero, ProcessId="1234", QueryName="wpad", Image="&lt;unknown process&gt;") + "</Events>"
    (tmp_path / "s.xml").write_text(xml)
    out, note = parse_sysmon(tmp_path / "s.xml", "C:\\dft\\s.exe")
    assert [e["target"] for e in out if e["category"] == "network"] == ["c2.example.org"]


def test_ghidra_location_avoids_dot_paths(tmp_path, monkeypatch):
    """Ghidra rejects project paths containing '.'-prefixed elements (e.g. ~/.local/share/dft)."""
    import os
    from dft.re.ghidra import ghidra_location
    plain = tmp_path / "ghidra" / "abc"
    plain.mkdir(parents=True)
    assert ghidra_location(plain) == str(plain.resolve())
    dotted = tmp_path / ".local" / "share" / "dft" / "ghidra" / "abc"
    dotted.mkdir(parents=True)
    run = tmp_path / "run"
    run.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(run))
    loc = ghidra_location(dotted)
    assert not any(p.startswith(".") for p in Path(loc).parts)
    assert Path(loc).resolve() == dotted.resolve()
    assert ghidra_location(dotted) == loc                      # idempotent
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / ".hidden"))   # unusable runtime dir -> private temp dir
    loc2 = ghidra_location(dotted)
    assert Path(loc2).resolve() == dotted.resolve() and oct(os.stat(Path(loc2).parent.parent).st_mode & 0o777) == "0o700"
