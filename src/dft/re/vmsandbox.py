"""Disposable Windows VM sandbox driven through libvirt and the QEMU guest agent.

Every run:

1. checks isolation of the configured VM (refuses NAT/bridged/user-mode
   networks, host shared folders and PCI/USB passthrough unless the analyst
   explicitly overrides network isolation),
2. reverts the VM to the configured clean snapshot,
3. copies the sample in through the guest agent and records a baseline of
   processes, services, tasks, autoruns, connections and files,
4. starts packet capture (pktmon) inside the guest and runs the sample,
5. after the timeout collects the state again, Sysmon events (if Sysmon is
   installed in the guest), the capture and copies of new files,
6. reverts the VM to the clean snapshot again - always, also on errors.

The sample executes only inside the VM. Requirements in the guest: Windows
10/11 with the QEMU guest agent service (and optionally Sysmon). The domain
needs an ``org.qemu.guest_agent.0`` virtio channel.
"""
from __future__ import annotations

import base64
import os
import datetime as dt
import json
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from dft.core.safety import make_readonly

GUEST_DIR = "C:\\dft"
COLLECTOR = Path(__file__).parent / "guest" / "collect_state.ps1"
CHUNK = 768 * 1024          # guest-file-read size (the reply comes back on stdout, no size limit)
WRITE_CHUNK = 64 * 1024     # guest-file-write: the base64 travels as ONE virsh argument, and Linux caps one argument at 128 KiB


class SandboxError(RuntimeError):
    pass


class IsolationError(SandboxError):
    pass


@dataclass
class VMConfig:
    domain: str = ""
    snapshot: str = ""
    uri: str = "qemu:///system"
    timeout: int = 120                 # seconds the sample is allowed to run
    allow_network: bool = False        # True only after an explicit analyst decision
    run_as_user: str = ""              # empty: SYSTEM via the guest agent; else an interactive user via a scheduled task
    capture_network: bool = True
    collect_sysmon: bool = True
    max_files_copied: int = 50
    max_file_size: int = 50 << 20
    boot_timeout: int = 240
    virsh: str = "virsh"

    @classmethod
    def from_settings(cls, s: dict) -> "VMConfig":
        return cls(domain=s.get("vm_domain", ""), snapshot=s.get("vm_snapshot", ""), uri=s.get("vm_libvirt_uri", "qemu:///system"),
                   timeout=int(s.get("vm_run_seconds", 120)), allow_network=bool(s.get("vm_allow_network", False)),
                   run_as_user=s.get("vm_run_as_user", ""), capture_network=bool(s.get("vm_capture_network", True)),
                   collect_sysmon=bool(s.get("vm_collect_sysmon", True)), virsh=s.get("vm_virsh_path", "virsh") or "virsh")


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    blocking: bool = True


@dataclass
class Readiness:
    checks: list[Check] = field(default_factory=list)

    @property
    def ready(self) -> bool:
        return all(c.ok or not c.blocking for c in self.checks)

    def reasons(self) -> list[str]:
        return [f"{c.name}: {c.detail}" for c in self.checks if not c.ok and c.blocking]

    def rows(self) -> list[dict]:
        return [{"check": c.name, "result": "pass" if c.ok else ("FAIL" if c.blocking else "warning"), "detail": c.detail}
                for c in self.checks]


class Virsh:
    def __init__(self, cfg: VMConfig):
        self.cfg = cfg

    def __call__(self, *args, timeout: int = 60, check: bool = True) -> str:
        exe = shutil.which(self.cfg.virsh) or self.cfg.virsh
        try:
            p = subprocess.run([exe, "-c", self.cfg.uri, *args], capture_output=True, text=True, timeout=timeout,
                               env={**os.environ, "LC_ALL": "C"})
        except FileNotFoundError as exc:
            raise SandboxError("virsh not found: install libvirt client tools") from exc
        except subprocess.TimeoutExpired as exc:
            raise SandboxError(f"virsh {args[0]} timed out") from exc
        if check and p.returncode != 0:
            raise SandboxError(f"virsh {' '.join(args[:2])} failed: {(p.stderr or p.stdout).strip()[:500]}")
        return p.stdout

    def agent(self, command: str, arguments: dict | None = None, timeout: int = 60):
        payload = {"execute": command}
        if arguments is not None:
            payload["arguments"] = arguments
        out = self("qemu-agent-command", self.cfg.domain, json.dumps(payload), "--timeout", str(timeout), timeout=timeout + 15)
        return json.loads(out).get("return")


# ---------------------------------------------------------------- readiness / isolation
def check_readiness(cfg: VMConfig) -> Readiness:
    r = Readiness()
    if not shutil.which(cfg.virsh):
        r.checks.append(Check("libvirt client", False, "virsh not found (install libvirt)"))
        return r
    r.checks.append(Check("libvirt client", True, shutil.which(cfg.virsh)))
    if not cfg.domain or not cfg.snapshot:
        r.checks.append(Check("configuration", False, "set the VM name (vm_domain) and clean snapshot (vm_snapshot) in Settings"))
        return r
    v = Virsh(cfg)
    try:
        xml = v("dumpxml", cfg.domain)
    except SandboxError as exc:
        r.checks.append(Check("domain", False, str(exc)))
        return r
    r.checks.append(Check("domain", True, cfg.domain))
    root = ET.fromstring(xml)
    snaps = [x.strip() for x in v("snapshot-list", cfg.domain, "--name", check=False).splitlines() if x.strip()]
    r.checks.append(Check("clean snapshot", cfg.snapshot in snaps,
                          f"'{cfg.snapshot}' found" if cfg.snapshot in snaps else f"snapshot '{cfg.snapshot}' not found (have: {', '.join(snaps) or 'none'})"))
    agent = any(c.find("target") is not None and c.find("target").get("name") == "org.qemu.guest_agent.0"
                for c in root.iter("channel"))
    r.checks.append(Check("guest agent channel", agent, "present" if agent else
                          "add a virtio channel named org.qemu.guest_agent.0 to the VM and install the QEMU guest agent in Windows"))
    # network isolation
    net_ok, details = True, []
    for iface in root.iter("interface"):
        t = iface.get("type")
        src = iface.find("source")
        if t == "network" and src is not None:
            name = src.get("network")
            try:
                nx = ET.fromstring(v("net-dumpxml", name))
                fwd = nx.find("forward")
                if fwd is not None:
                    net_ok = False
                    details.append(f"network '{name}' forwards traffic (mode={fwd.get('mode', 'nat')}): the guest can reach other networks")
                else:
                    details.append(f"network '{name}' is isolated (no forwarding)")
            except Exception as exc:
                net_ok = False
                details.append(f"network '{name}' could not be inspected: {exc}")
        elif t in ("bridge", "direct", "ethernet", "user", "vhostuser"):
            net_ok = False
            details.append(f"{t} interface gives the guest access to real networks")
        else:
            details.append(f"{t} interface")
    if not details:
        details.append("no network interfaces (fully offline)")
    r.checks.append(Check("network isolation", net_ok or cfg.allow_network,
                          "; ".join(details) + ("" if net_ok else (" - OVERRIDDEN by analyst setting vm_allow_network"
                                                                    if cfg.allow_network else
                                                                    " - use an isolated libvirt network (see docs/SANDBOX.md)"))))
    shares = [fs.find("target").get("dir") for fs in root.iter("filesystem") if fs.find("target") is not None]
    r.checks.append(Check("no host shared folders", not shares, "none" if not shares else
                          f"host folders shared into the guest: {', '.join(shares)} - malware could modify host files"))
    passthrough = [h.get("type") for h in root.iter("hostdev")]
    r.checks.append(Check("no device passthrough", not passthrough, "none" if not passthrough else
                          f"{len(passthrough)} host device(s) passed through ({', '.join(passthrough)}) - remove them for malware runs"))
    spice = any(c.get("type") == "spicevmc" for c in root.iter("channel"))
    r.checks.append(Check("clipboard / drag-and-drop channel", not spice,
                          "none" if not spice else "SPICE agent channel present: shared clipboard/drag-and-drop with the viewer", blocking=False))
    return r


# ---------------------------------------------------------------- guest helpers
class Guest:
    def __init__(self, v: Virsh):
        self.v = v

    def wait_agent(self, timeout: int, cancelled=None) -> None:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if cancelled and cancelled():
                raise SandboxError("cancelled")
            try:
                self.v.agent("guest-ping", timeout=5)
                return
            except SandboxError:
                time.sleep(3)
        raise SandboxError(f"guest agent did not answer within {timeout}s (is the QEMU guest agent service running in Windows?)")

    def exec(self, path: str, args: list[str], wait: bool = True, timeout: int = 300, cancelled=None) -> dict:
        r = self.v.agent("guest-exec", {"path": path, "arg": args, "capture-output": wait})
        pid = r["pid"]
        if not wait:
            return {"pid": pid}
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if cancelled and cancelled():
                raise SandboxError("cancelled")
            st = self.v.agent("guest-exec-status", {"pid": pid})
            if st.get("exited"):
                dec = lambda k: base64.b64decode(st.get(k, "") or "").decode("utf-8", "replace")
                return {"pid": pid, "exitcode": st.get("exitcode"), "stdout": dec("out-data"), "stderr": dec("err-data")}
            time.sleep(1)
        raise SandboxError(f"guest command {path} did not finish within {timeout}s")

    def ps(self, script: str, timeout: int = 300, cancelled=None) -> dict:
        return self.exec("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                         ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], True, timeout, cancelled)

    def write(self, guest_path: str, data: bytes) -> None:
        h = self.v.agent("guest-file-open", {"path": guest_path, "mode": "wb"})
        try:
            for i in range(0, len(data), WRITE_CHUNK):
                self.v.agent("guest-file-write", {"handle": h, "buf-b64": base64.b64encode(data[i:i + WRITE_CHUNK]).decode()})
        finally:
            self.v.agent("guest-file-close", {"handle": h})

    def read(self, guest_path: str, limit: int = 256 << 20) -> bytes:
        h = self.v.agent("guest-file-open", {"path": guest_path, "mode": "rb"})
        out = bytearray()
        try:
            while len(out) < limit:
                r = self.v.agent("guest-file-read", {"handle": h, "count": CHUNK})
                out += base64.b64decode(r.get("buf-b64", ""))
                if r.get("eof") or not r.get("count"):
                    break
        finally:
            self.v.agent("guest-file-close", {"handle": h})
        return bytes(out)


# ---------------------------------------------------------------- run
def run(sample: str | Path, workdir: str | Path, cfg: VMConfig, args: str = "", progress=None, cancelled=None) -> dict:
    progress = progress or (lambda p, m: None)
    ready = check_readiness(cfg)
    if not ready.ready:
        raise IsolationError("VM sandbox not ready: " + "; ".join(ready.reasons()))
    v = Virsh(cfg)
    g = Guest(v)
    out = Path(workdir)
    out.mkdir(parents=True, exist_ok=True)
    sample = Path(sample)
    name = re.sub(r"[^A-Za-z0-9._-]", "_", sample.name)
    if not re.search(r"\.(exe|dll|scr|com|bat|cmd|ps1|vbs|js|hta|msi|doc[mx]?|xls[mx]?|pdf)$", name, re.I):
        name += ".exe"
    gsample = f"{GUEST_DIR}\\{name}"
    log: list[str] = []
    result = {"engine": "libvirt VM sandbox", "domain": cfg.domain, "snapshot": cfg.snapshot, "readiness": ready.rows(),
              "log": log, "errors": [], "artifacts": []}

    def step(pct, msg):
        log.append(f"{dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')} {msg}")
        progress(pct, msg)
    try:
        step(3, f"reverting {cfg.domain} to snapshot '{cfg.snapshot}'")
        v("snapshot-revert", cfg.domain, cfg.snapshot, "--running", "--force", timeout=300)
        step(8, "waiting for the guest agent")
        g.wait_agent(cfg.boot_timeout, cancelled)
        try:            # a reverted snapshot resumes with the clock of the moment it was taken
            v.agent("guest-set-time", {"time": time.time_ns()}, timeout=30)
        except SandboxError as exc:
            result["errors"].append(f"guest clock not synchronised (event times may be off): {exc}")
        g.ps(f"New-Item -ItemType Directory -Force -Path '{GUEST_DIR}' | Out-Null", 60, cancelled)
        step(12, "copying sample and collector into the guest")
        g.write(gsample, sample.read_bytes())
        g.write(f"{GUEST_DIR}\\collect.ps1", COLLECTOR.read_bytes())
        step(18, "recording baseline state")
        g.ps(f"& '{GUEST_DIR}\\collect.ps1' -Out '{GUEST_DIR}\\before.json'", 600, cancelled)
        start_utc = g.ps("(Get-Date).ToUniversalTime().ToString('o')", 30)["stdout"].strip()
        if cfg.capture_network:
            r = g.ps(f"pktmon filter remove | Out-Null; pktmon start --capture --pkt-size 0 --file-name '{GUEST_DIR}\\cap.etl' | Out-Null; $LASTEXITCODE", 60)
            if r["stdout"].strip() not in ("0", ""):
                result["errors"].append("pktmon could not start: network capture unavailable in this guest")
        step(25, f"running sample for {cfg.timeout}s")
        if cfg.run_as_user:
            g.ps(f"schtasks /create /tn DFTSample /tr '\"{gsample}\" {args}' /sc once /st 23:59 /ru '{cfg.run_as_user}' /it /f | Out-Null;"
                 " schtasks /run /tn DFTSample | Out-Null", 60)
            result["run_as"] = cfg.run_as_user
        elif name.lower().endswith(".dll"):
            g.exec("C:\\Windows\\System32\\rundll32.exe", [gsample + ",DllMain"] + ([args] if args else []), wait=False)
            result["run_as"] = "SYSTEM (rundll32)"
        else:
            g.exec(gsample, args.split() if args else [], wait=False)
            result["run_as"] = "SYSTEM"
        t_end = time.monotonic() + cfg.timeout
        while time.monotonic() < t_end:
            if cancelled and cancelled():
                result["errors"].append("run cancelled by analyst before the timeout")
                break
            progress(25 + int(50 * (1 - (t_end - time.monotonic()) / cfg.timeout)), "sample running")
            time.sleep(2)
        step(76, "collecting post-run state")
        if cfg.capture_network:
            g.ps(f"pktmon stop | Out-Null; pktmon etl2pcap '{GUEST_DIR}\\cap.etl' --out '{GUEST_DIR}\\cap.pcapng' | Out-Null", 300)
        g.ps(f"& '{GUEST_DIR}\\collect.ps1' -Out '{GUEST_DIR}\\after.json'", 600, cancelled)
        if cfg.collect_sysmon:
            q = f"*[System[TimeCreated[@SystemTime>='{start_utc}']]]"
            g.ps(f"wevtutil qe Microsoft-Windows-Sysmon/Operational /q:\"{q}\" /f:xml /e:Events | Out-File -Encoding utf8 '{GUEST_DIR}\\sysmon.xml'", 600)
        step(85, "copying results out of the guest")
        for nm in ("before.json", "after.json", "sysmon.xml", "cap.pcapng"):
            try:
                data = g.read(f"{GUEST_DIR}\\{nm}")
                if data:
                    (out / nm).write_bytes(data)
                    make_readonly(out / nm)
                    result["artifacts"].append(str(out / nm))
            except SandboxError as exc:
                if nm not in ("sysmon.xml", "cap.pcapng") or (nm == "sysmon.xml" and cfg.collect_sysmon):
                    result["errors"].append(f"{nm} not collected: {exc}")
        before = _load_state(out / "before.json")
        after = _load_state(out / "after.json")
        diff_events = classify_noise(diff_states(before, after, gsample))
        sysmon_events, sysmon_note = parse_sysmon(out / "sysmon.xml", gsample)
        classify_noise(sysmon_events)
        if sysmon_note:
            result["errors"].append(sysmon_note)
        dropped = []
        new_files = [e for e in diff_events if e["event"] in ("file_create", "file_modify")]
        for e in new_files[:cfg.max_files_copied]:
            if int(e["details"].get("size") or 0) > cfg.max_file_size:
                continue
            try:
                data = g.read(e["target"], cfg.max_file_size)
            except SandboxError:
                continue
            import hashlib
            sha = hashlib.sha256(data).hexdigest()
            d = out / "dropped"
            d.mkdir(exist_ok=True)
            fp = d / f"{sha[:16]}_{Path(e['target'].replace(chr(92), '/')).name}"
            if not fp.exists():
                fp.write_bytes(data)
                make_readonly(fp)
            dropped.append({"guest_path": e["target"], "size": len(data), "sha256": sha, "file": str(fp)})
        result.update(events=sysmon_events + diff_events, dropped=dropped, sysmon_available=bool(sysmon_events) or not sysmon_note,
                      pcap=str(out / "cap.pcapng") if (out / "cap.pcapng").exists() else None, start_utc=start_utc)
    finally:
        step(95, f"reverting {cfg.domain} to the clean snapshot")
        try:
            v("snapshot-revert", cfg.domain, cfg.snapshot, "--force", timeout=300)
            v("destroy", cfg.domain, check=False)
            step(99, "VM reverted and stopped")
        except SandboxError as exc:
            result["errors"].append(f"REVERT FAILED - the VM may still contain the sample: {exc}")
    result.setdefault("events", [])
    result.setdefault("dropped", [])
    return result


# ---------------------------------------------------------------- state diff / sysmon
def _load_state(p: Path) -> dict:
    if not p.exists():
        return {}
    txt = p.read_bytes().decode("utf-8-sig", "replace")
    try:
        return json.loads(txt)
    except json.JSONDecodeError:
        return {}


def _ev(seq, category, event, target, value="", **details):
    return {"seq": seq, "run": 0, "time": details.pop("time", None), "tick": None, "pid": details.pop("pid", None), "tid": None,
            "pc": None, "category": category, "event": event, "api": None, "target": target or "", "value": str(value or ""),
            "details": details}


# DFT's own tooling inside the guest: never reported as sample behaviour
INFRA = re.compile(r"gspawn-win64-helper|qemu-ga|\\dft\\collect\.ps1|\bpktmon\b|wevtutil", re.I)
# Windows background activity that changes during any run; still listed, as category 'other', but no IOCs or copies
BACKGROUND_FILES = re.compile(r"\\Microsoft\.Windows\.Search_[^\\]+\\|\\Microsoft\\EdgeUpdate\\Log\\|\\Windows\\Logs\\|"
                              r"\\SoftwareDistribution\\|\\ServiceProfiles\\|\\Windows Defender\\|"
                              r"\\Microsoft\\Windows\\(Explorer|Caches|Notifications|ActionCenterCache)\\|"
                              r"\\System32\\(LogFiles|wdi|sru)\\|\.etl$", re.I)
BACKGROUND_PROCS = re.compile(r"\\(MicrosoftEdgeUpdate|SearchProtocolHost|SearchFilterHost|SearchIndexer|WmiPrvSE|TiWorker|"
                              r"TrustedInstaller|backgroundTaskHost|RuntimeBroker|sppsvc|taskhostw|MpCmdRun|MsMpEng|"
                              r"CompatTelRunner|smartscreen|dllhost|audiodg|WUDFHost)\.exe", re.I)


def classify_noise(events: list[dict]) -> list[dict]:
    """Re-label DFT tooling and Windows background activity as category 'other' (kept, but not counted as behaviour)."""
    for e in events:
        tgt = str(e.get("target") or "") + " " + str((e.get("details") or {}).get("image") or "")
        if INFRA.search(tgt):
            e["category"], e["event"] = "other", "dft_tooling:" + e["event"]
        elif e["category"] == "file" and BACKGROUND_FILES.search(tgt):
            e["category"], e["event"] = "other", "background:" + e["event"]
        elif e["category"] == "process" and BACKGROUND_PROCS.search(tgt):
            e["category"], e["event"] = "other", "background:" + e["event"]
    return events


def diff_states(before: dict, after: dict, sample_path: str = "") -> list[dict]:
    ev = []
    n = 0
    if not before or not after:
        return ev
    bf = {f["p"].lower(): f for f in before.get("files") or []}
    af = {f["p"].lower(): f for f in after.get("files") or []}
    skip = re.compile(r"\\dft\\|\\Windows\\Temp\\.*\.(etl|tmp)$|pktmon|\\Prefetch\\|\\WER\\|\\Microsoft\\Windows\\WebCache|"
                      r"\\Microsoft\\Search\\|ntuser\.dat\.log|UsrClass\.dat", re.I)
    for k, f in af.items():
        if skip.search(f["p"]):
            continue
        if k not in bf:
            ev.append(_ev(n, "file", "file_create", f["p"], f["s"], size=f["s"], modified=f["m"]))
            n += 1
        elif bf[k]["m"] != f["m"] or bf[k]["s"] != f["s"]:
            ev.append(_ev(n, "file", "file_modify", f["p"], f["s"], size=f["s"], modified=f["m"], previous_size=bf[k]["s"]))
            n += 1
    for k, f in bf.items():
        if k not in af and not skip.search(f["p"]):
            ev.append(_ev(n, "file", "file_delete", f["p"], f["s"]))
            n += 1
    key = lambda a: (a["key"].lower(), a["name"].lower())
    ba = {key(a): a for a in before.get("autoruns") or []}
    for a in after.get("autoruns") or []:
        if key(a) not in ba or ba[key(a)]["value"] != a["value"]:
            ev.append(_ev(n, "registry", "reg_write_value", a["key"], a["name"], data=a["value"]))
            n += 1
    bs = {s["name"].lower(): s for s in before.get("services") or []}
    for s in after.get("services") or []:
        if s["name"].lower() not in bs:
            ev.append(_ev(n, "registry", "service_created", f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{s['name']}", s["name"],
                          image=s.get("path"), start=s.get("start")))
            n += 1
    bt = {t["name"].lower() for t in before.get("tasks") or []}
    for t in after.get("tasks") or []:
        if t["name"].lower() not in bt:
            ev.append(_ev(n, "registry", "task_created", t["name"], t.get("action", ""), action=t.get("action")))
            n += 1
    bp = {(p["pid"], (p.get("name") or "").lower()) for p in before.get("processes") or []}
    sp = sample_path.lower()
    for p in after.get("processes") or []:
        if (p["pid"], (p.get("name") or "").lower()) not in bp:
            path = (p.get("path") or "").lower()
            noise = path.startswith("c:\\windows\\") and sp.rsplit("\\", 1)[-1] not in (p.get("cmd") or "").lower()
            ev.append(_ev(n, "other" if noise else "process", "process_running", p.get("cmd") or p.get("path") or p.get("name"), p["pid"],
                          pid=p["pid"], ppid=p.get("ppid"), image=p.get("path")))
            n += 1
    bc = {(c["remote"], c["pid"]) for c in before.get("connections") or []}
    for c in after.get("connections") or []:
        if (c["remote"], c["pid"]) not in bc and not c["remote"].startswith(("0.0.0.0", "::", "127.")):
            host, _, port = c["remote"].rpartition(":")
            ev.append(_ev(n, "network", "net_traffic", host, port, pid=c["pid"], state=c["state"], local=c["local"]))
            n += 1
    return ev


SYSMON = {1: ("process", "process_create"), 3: ("network", "net_traffic"), 22: ("network", "net_dns"), 11: ("file", "file_create"),
          23: ("file", "file_delete"), 26: ("file", "file_delete"), 12: ("registry", "reg_create_key"), 13: ("registry", "reg_write_value"),
          14: ("registry", "reg_rename"), 8: ("memory", "thread_inject"), 25: ("memory", "process_tampering"), 7: ("module", "module_load"),
          10: ("memory", "process_access"), 15: ("file", "file_stream")}


def parse_sysmon(path: Path, sample_guest_path: str) -> tuple[list[dict], str]:
    """Sysmon XML (wevtutil /e:Events) -> normalised events limited to the sample's process tree."""
    if not path.exists():
        return [], "Sysmon events not collected (Sysmon not installed in the guest or log empty)"
    try:
        root = ET.fromstring(path.read_bytes().decode("utf-8-sig", "replace"))
    except ET.ParseError as exc:
        return [], f"Sysmon XML unreadable: {exc}"
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    recs = []
    for e in root.findall("e:Event", ns):
        eid = int(e.findtext("e:System/e:EventID", "0", ns))
        t = e.find("e:System/e:TimeCreated", ns)
        data = {d.get("Name"): (d.text or "") for d in e.findall("e:EventData/e:Data", ns)}
        recs.append((eid, t.get("SystemTime") if t is not None else None, data))
    if not recs:
        return [], ""
    sample = sample_guest_path.lower()
    tree: set[str] = set()
    for eid, _, d in recs:                  # process tree from ProcessCreate events
        if eid == 1 and (d.get("Image", "").lower() == sample or d.get("ParentProcessGuid") in tree
                         or sample.rsplit("\\", 1)[-1] in d.get("CommandLine", "").lower()):
            tree.add(d.get("ProcessGuid"))
    # Sysmon logs some events (notably DNS, ID 22) with an all-zero ProcessGuid when the process has
    # already exited; those are matched by process id against the processes of the tree instead.
    tree_pids = {d.get("ProcessId") for eid, _, d in recs if eid == 1 and d.get("ProcessGuid") in tree}
    zero_guid = "{00000000-0000-0000-0000-000000000000}"
    out = []
    n = 10000
    for eid, ts, d in recs:
        if eid not in SYSMON:
            continue
        orphan = d.get("ProcessGuid") in ("", None, zero_guid) and d.get("ProcessId") in tree_pids
        if d.get("ProcessGuid") not in tree and d.get("SourceProcessGuid") not in tree and d.get("Image", "").lower() != sample \
                and not orphan:
            continue
        if orphan and d.get("Image", "").startswith("<"):
            d = {**d, "Image": "(process exited; matched by process id)"}
        cat, ev = SYSMON[eid]
        if eid == 1:
            tgt, val = d.get("CommandLine") or d.get("Image"), d.get("ProcessId")
        elif eid == 3:
            tgt, val = d.get("DestinationHostname") or d.get("DestinationIp"), d.get("DestinationPort")
        elif eid == 22:
            tgt, val = d.get("QueryName"), d.get("QueryResults")
        elif eid in (11, 23, 26, 15):
            tgt, val = d.get("TargetFilename"), ""
        elif eid in (12, 13, 14):
            obj = d.get("TargetObject", "")
            key, _, valname = obj.rpartition("\\") if eid == 13 else (obj, "", "")
            tgt, val = (key or obj), (valname if eid == 13 else d.get("EventType", ""))
            if eid == 13:
                d = {**d, "data": d.get("Details")}
        elif eid in (8, 10, 25):
            tgt, val = d.get("TargetImage") or d.get("Image"), d.get("GrantedAccess") or d.get("Type", "")
        else:
            tgt, val = d.get("ImageLoaded") or d.get("Image"), ""
        out.append(_ev(n, cat, ev, tgt, val, time=ts, pid=int(d["ProcessId"]) if (d.get("ProcessId") or "").isdigit() else None,
                       sysmon_event_id=eid, image=d.get("Image"), **{k: v for k, v in d.items() if k in ("ParentImage", "ParentCommandLine",
                                                                                                         "User", "Hashes", "data", "Protocol")}))
        n += 1
    return out, ""


def isolated_network_xml(name: str = "dft-isolated") -> str:
    """libvirt network with no forwarding and no host IP address.

    Guests on it can only reach each other: the host has no address on the
    bridge, so worms scanning the local subnet (e.g. SMB) cannot reach host
    services, and there is no route to any other network.
    """
    return f"<network>\n  <name>{name}</name>\n  <bridge name='virbr-dft' stp='on' delay='0'/>\n</network>\n"
