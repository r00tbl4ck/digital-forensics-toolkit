#!/usr/bin/env python3
"""Test double for `virsh` + QEMU guest agent. State lives in $FAKE_VIRSH_STATE (JSON).

Simulates a Windows guest: an in-memory file system, a state collector that
reports extra artefacts once the sample "ran", and Sysmon XML output.
"""
import base64
import json
import os
import re
import sys

STATE = os.environ["FAKE_VIRSH_STATE"]
st = json.load(open(STATE)) if os.path.exists(STATE) else {}
st.setdefault("fs", {}); st.setdefault("calls", []); st.setdefault("handles", {}); st.setdefault("execs", {})
st.setdefault("ran", False); st.setdefault("pid", 1000)
args = sys.argv[3:] if sys.argv[1] == "-c" else sys.argv[1:]
cmd = args[0]
st["calls"].append(args[:2] if cmd != "qemu-agent-command" else ["agent", json.loads(args[2])["execute"]])
NETWORK = os.environ.get("FAKE_VIRSH_NETWORK", "<network><name>iso</name></network>")
SAMPLE = "C:\\dft\\" + os.environ.get("FAKE_SAMPLE_NAME", "beh.exe")


def state(ran):
    s = {"processes": [{"pid": 4, "ppid": 0, "name": "System", "path": None, "cmd": None}],
         "services": [{"name": "Dhcp", "path": "svchost.exe", "start": "Auto", "state": "Running"}],
         "tasks": [], "autoruns": [], "connections": [],
         "files": [{"p": "C:\\Users\\bob\\Documents\\report.docx", "s": 100, "m": "2026-01-01T00:00:00Z"}]}
    if ran:
        s["files"].append({"p": "C:\\ProgramData\\svc\\updater.exe", "s": 12, "m": "2026-12-17T10:00:05Z"})
        s["files"][0]["m"] = "2026-12-17T10:00:06Z"
        s["autoruns"].append({"key": "HKEY_USERS\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "name": "Updater",
                              "value": "C:\\ProgramData\\svc\\updater.exe"})
        s["services"].append({"name": "EvilSvc", "path": "C:\\ProgramData\\svc\\updater.exe", "start": "Auto", "state": "Running"})
        s["processes"].append({"pid": 5000, "ppid": 4, "name": "updater.exe", "path": "C:\\ProgramData\\svc\\updater.exe", "cmd": "updater.exe"})
        s["connections"].append({"local": "10.0.0.5:50000", "remote": "203.0.113.50:443", "state": "SynSent", "pid": 5000})
    return s


SYSMON = """<Events><Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>1</EventID><TimeCreated SystemTime='2026-12-17T10:00:01.000Z'/></System><EventData><Data Name='ProcessGuid'>{A}</Data><Data Name='ProcessId'>4242</Data><Data Name='Image'>SAMPLE</Data><Data Name='CommandLine'>SAMPLE</Data><Data Name='ParentProcessGuid'>{P}</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>1</EventID><TimeCreated SystemTime='2026-12-17T10:00:02.000Z'/></System><EventData><Data Name='ProcessGuid'>{B}</Data><Data Name='ProcessId'>4300</Data><Data Name='Image'>C:\\Windows\\System32\\vssadmin.exe</Data><Data Name='CommandLine'>vssadmin delete shadows /all /quiet</Data><Data Name='ParentProcessGuid'>{A}</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>22</EventID><TimeCreated SystemTime='2026-12-17T10:00:03.000Z'/></System><EventData><Data Name='ProcessGuid'>{A}</Data><Data Name='ProcessId'>4242</Data><Data Name='Image'>SAMPLE</Data><Data Name='QueryName'>c2.dft-test.example.net</Data><Data Name='QueryResults'>-</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>13</EventID><TimeCreated SystemTime='2026-12-17T10:00:04.000Z'/></System><EventData><Data Name='ProcessGuid'>{A}</Data><Data Name='ProcessId'>4242</Data><Data Name='Image'>SAMPLE</Data><Data Name='TargetObject'>HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater</Data><Data Name='Details'>C:\\ProgramData\\svc\\updater.exe</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>11</EventID><TimeCreated SystemTime='2026-12-17T10:00:05.000Z'/></System><EventData><Data Name='ProcessGuid'>{A}</Data><Data Name='ProcessId'>4242</Data><Data Name='Image'>SAMPLE</Data><Data Name='TargetFilename'>C:\\ProgramData\\svc\\updater.exe</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>11</EventID><TimeCreated SystemTime='2026-12-17T10:00:05.000Z'/></System><EventData><Data Name='ProcessGuid'>{OTHER}</Data><Data Name='ProcessId'>800</Data><Data Name='Image'>C:\\Windows\\explorer.exe</Data><Data Name='TargetFilename'>C:\\Users\\bob\\noise.txt</Data></EventData></Event>
</Events>""".replace("SAMPLE", SAMPLE)

out, rc = "", 0
if cmd == "dumpxml":
    out = ("<domain><name>sandbox</name><devices><channel type='unix'><target type='virtio' name='org.qemu.guest_agent.0'/></channel>"
           "<interface type='network'><source network='iso'/></interface></devices></domain>")
elif cmd == "net-dumpxml":
    out = NETWORK
elif cmd == "snapshot-list":
    out = "clean base\n"
elif cmd == "snapshot-revert":
    st["fs"] = {}; st["ran"] = False
elif cmd == "destroy":
    pass
elif cmd == "qemu-agent-command":
    req = json.loads(args[2]); ex = req["execute"]; a = req.get("arguments", {})
    ret = {}
    if ex == "guest-exec":
        st["pid"] += 1; pid = st["pid"]; stdout = ""
        if a["path"].lower().endswith("powershell.exe"):
            script = a["arg"][-1]
            m = re.search(r"-Out '([^']+)'", script)
            if "collect.ps1" in script and m:
                st["fs"][m.group(1)] = base64.b64encode(json.dumps(state(st["ran"])).encode("utf-8-sig")).decode()
            elif "ToUniversalTime" in script:
                stdout = "2026-12-17T10:00:00.0000000Z\n"
            elif "wevtutil" in script:
                st["fs"]["C:\\dft\\sysmon.xml"] = base64.b64encode(SYSMON.encode()).decode()
        elif a["path"] == SAMPLE:
            st["ran"] = True
            st["fs"]["C:\\ProgramData\\svc\\updater.exe"] = base64.b64encode(b"MZ-dropped!!").decode()
        st["execs"][str(pid)] = base64.b64encode(stdout.encode()).decode()
        ret = {"pid": pid}
    elif ex == "guest-exec-status":
        ret = {"exited": True, "exitcode": 0, "out-data": st["execs"].get(str(a["pid"]), "")}
    elif ex == "guest-file-open":
        h = str(len(st["handles"]) + 1)
        if "w" in a["mode"]:
            st["fs"][a["path"]] = ""
        elif a["path"] not in st["fs"]:
            print("error: Guest agent command failed, error was 'No such file'", file=sys.stderr); rc = 1
        st["handles"][h] = [a["path"], 0]
        ret = int(h)
    elif ex == "guest-file-write":
        path = st["handles"][str(a["handle"])][0]
        cur = base64.b64decode(st["fs"].get(path, "")) + base64.b64decode(a["buf-b64"])
        st["fs"][path] = base64.b64encode(cur).decode(); ret = {"count": len(base64.b64decode(a["buf-b64"]))}
    elif ex == "guest-file-read":
        path, pos = st["handles"][str(a["handle"])]
        data = base64.b64decode(st["fs"].get(path, ""))
        chunk = data[pos:pos + a["count"]]
        st["handles"][str(a["handle"])][1] = pos + len(chunk)
        ret = {"count": len(chunk), "buf-b64": base64.b64encode(chunk).decode(), "eof": pos + len(chunk) >= len(data)}
    if rc == 0:
        out = json.dumps({"return": ret})
json.dump(st, open(STATE, "w"))
print(out)
sys.exit(rc)
