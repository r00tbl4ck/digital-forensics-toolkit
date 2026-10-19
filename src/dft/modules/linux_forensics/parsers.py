"""Linux artifact parsers: syslog/auth logs, journal, utmp/wtmp/btmp, lastlog, accounts, cron, systemd, shell history, SSH, network config."""
from __future__ import annotations

import datetime as _dt
import json
import re
import shutil
import struct
import subprocess
from pathlib import Path

from dft.core.safety import open_readonly
from dft.core.timeutil import Stamp, from_unix, localize, parse_iso

SYSLOG_RX = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<prog>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")
ISO_RX = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+(?P<prog>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")
MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
SUSPICIOUS_SHELL = re.compile(r"(?i)(curl|wget)[^|;]*\|\s*(ba|z|da)?sh|base64\s+(-d|--decode)|/dev/tcp/|nc(at)?\s+(-e|-c)\s|bash\s+-i\s+>&|"
                              r"python[23]?\s+-c\s+.*socket|chmod\s+\+?[0-7]*x?\s+/(tmp|dev/shm|var/tmp)/|/dev/shm/|history\s+-c|unset\s+HISTFILE|"
                              r"rm\s+(-\w+\s+)*\S*\.(bash_|zsh_)?history|HISTSIZE=0|iptables\s+-F|setenforce\s+0|insmod\s|crontab\s+-r|"
                              r"useradd|adduser|passwd\s+root|echo\s+.*>>\s*/etc/(passwd|shadow|sudoers)|authorized_keys|xmrig|minerd|"
                              r"ssh-keygen|scp\s+\S+@|rsync\s+.*@|tar\s+.*(/etc/shadow|/home)|LD_PRELOAD=|mkfifo|socat\s")


def read_text(path: Path, limit: int = 256 << 20) -> str:
    with open_readonly(path) as fh:
        data = fh.read(limit)
    if path.suffix == ".gz" or data[:2] == b"\x1f\x8b":
        import gzip
        import io
        data = gzip.GzipFile(fileobj=io.BytesIO(data)).read(limit)
    return data.decode("utf-8", "replace")


def parse_syslog_lines(text: str, year_hint: int, tz=None, tz_label=None, source="syslog"):
    """Yield dict(stamp, host, prog, pid, msg, line). Classic syslog lines carry no year or zone;
    the year is inferred (documented in tz_note) and the time is localized only if a zone is given."""
    prev_month = None
    year = year_hint
    lines = text.splitlines()
    # walk backwards so rollover (Dec -> Jan) decrements the year correctly
    out = []
    for i in range(len(lines) - 1, -1, -1):
        line = lines[i]
        m = ISO_RX.match(line)
        if m:
            st = parse_iso(m.group("ts"))
            out.append({"stamp": st, "host": m.group("host"), "prog": m.group("prog"), "pid": m.group("pid"), "msg": m.group("msg"), "line": i + 1})
            continue
        m = SYSLOG_RX.match(line)
        if not m:
            continue
        mon = MONTHS.get(m.group("mon"))
        if not mon:
            continue
        if prev_month is not None and mon > prev_month + 6:
            year -= 1
        prev_month = mon
        try:
            naive = _dt.datetime.strptime(f"{year}-{mon:02d}-{int(m.group('day')):02d} {m.group('time')}", "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        st = localize(naive, line[:15], "s", tz, tz_label)
        st.tz_note += f"; year {year} INFERRED (syslog has no year)"
        out.append({"stamp": st, "host": m.group("host"), "prog": m.group("prog"), "pid": m.group("pid"), "msg": m.group("msg"), "line": i + 1})
    out.reverse()
    return out


AUTH_PATTERNS = [
    (re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"), "ssh_login_success", "info"),
    (re.compile(r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"), "ssh_login_failure", "low"),
    (re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+)"), "ssh_invalid_user", "low"),
    (re.compile(r"Disconnected from (?:authenticating |invalid )?user (?P<user>\S+) (?P<ip>\S+) port"), "ssh_disconnect", "info"),
    (re.compile(r"^\s*(?P<user>\S+) : (?:TTY=(?P<tty>\S+) ; )?PWD=(?P<pwd>\S+) ; USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$"), "sudo_command", "info"),
    (re.compile(r"(?P<user>\S+) : (?:\d+ incorrect password attempts?|user NOT in sudoers)"), "sudo_failure", "medium"),
    (re.compile(r"pam_unix\((?P<svc>[^:]+):session\): session opened for user (?P<user>\S+?)(?:\(uid=\d+\))?(?: by (?P<by>\S*))?$"), "session_opened", "info"),
    (re.compile(r"pam_unix\((?P<svc>[^:]+):auth\): authentication failure;.*?(?:rhost=(?P<ip>\S*))?\s*(?:user=(?P<user>\S+))?$"), "auth_failure", "low"),
    (re.compile(r"new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)"), "user_created", "medium"),
    (re.compile(r"new group: name=(?P<group>[^,]+)"), "group_created", "low"),
    (re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'"), "group_membership_added", "medium"),
    (re.compile(r"password changed for (?P<user>\S+)"), "password_changed", "low"),
    (re.compile(r"delete user '(?P<user>[^']+)'"), "user_deleted", "medium"),
    (re.compile(r"(?:Successful su|session opened) for (?P<target>\S+) by (?P<user>\S+)"), "su", "low"),
    (re.compile(r"FAILED SU \(to (?P<target>\S+)\) (?P<user>\S+)"), "su_failure", "medium"),
]


def classify_auth(msg: str) -> tuple[str, str, dict] | None:
    for rx, et, sev in AUTH_PATTERNS:
        m = rx.search(msg)
        if m:
            return et, sev, {k: v for k, v in m.groupdict().items() if v}
    return None


def journal_entries(path: Path, max_entries=200000):
    exe = shutil.which("journalctl")
    if not exe:
        raise RuntimeError("journalctl not available: binary journal files cannot be decoded on this host")
    proc = subprocess.run([exe, "--file", str(path), "-o", "json", "--no-pager", "-n", str(max_entries)], capture_output=True, text=True, timeout=600)
    if proc.returncode != 0 and not proc.stdout:
        raise RuntimeError(proc.stderr.strip()[:300])
    for line in proc.stdout.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        ts = int(e.get("__REALTIME_TIMESTAMP", 0))
        st = from_unix(ts / 1e6, "us")
        st.original = f"__REALTIME_TIMESTAMP {ts}"
        st.tz_note = "UTC (journal realtime, microseconds)"
        msg = e.get("MESSAGE", "")
        if isinstance(msg, list):
            msg = bytes(msg).decode("utf-8", "replace")
        yield {"stamp": st, "host": e.get("_HOSTNAME", ""), "prog": e.get("SYSLOG_IDENTIFIER") or e.get("_COMM", ""), "pid": e.get("_PID"),
               "msg": msg, "unit": e.get("_SYSTEMD_UNIT", ""), "priority": e.get("PRIORITY"), "uid": e.get("_UID"), "cmdline": e.get("_CMDLINE", "")}


UT_TYPES = {0: "EMPTY", 1: "RUN_LVL", 2: "BOOT_TIME", 3: "NEW_TIME", 4: "OLD_TIME", 5: "INIT_PROCESS", 6: "LOGIN_PROCESS",
            7: "USER_PROCESS", 8: "DEAD_PROCESS", 9: "ACCOUNTING"}


def parse_utmp(data: bytes) -> list[dict]:
    out = []
    size = 384
    for i in range(0, len(data) - size + 1, size):
        rec = data[i:i + size]
        ut_type, pid = struct.unpack_from("<hxxi", rec, 0)
        if ut_type not in UT_TYPES:
            continue
        line = rec[8:40].split(b"\x00")[0].decode("utf-8", "replace")
        user = rec[44:76].split(b"\x00")[0].decode("utf-8", "replace")
        host = rec[76:332].split(b"\x00")[0].decode("utf-8", "replace")
        sec, usec = struct.unpack_from("<ii", rec, 340)
        addr = rec[348:364]
        ip = ""
        if any(addr[4:]):
            import socket
            ip = socket.inet_ntop(socket.AF_INET6, addr)
        elif any(addr[:4]):
            ip = ".".join(str(b) for b in addr[:4])
        st = from_unix(sec + usec / 1e6, "us")
        out.append({"type": UT_TYPES[ut_type], "pid": pid, "line": line, "user": user, "host": host, "ip": ip, "stamp": st})
    return out


def parse_lastlog(data: bytes, uid_names: dict[int, str]) -> list[dict]:
    out = []
    size = 292
    for uid in range(len(data) // size):
        rec = data[uid * size:(uid + 1) * size]
        t = struct.unpack_from("<i", rec, 0)[0]
        if t <= 0:
            continue
        out.append({"uid": uid, "user": uid_names.get(uid, ""), "line": rec[4:36].split(b"\x00")[0].decode("utf-8", "replace"),
                    "host": rec[36:292].split(b"\x00")[0].decode("utf-8", "replace"), "stamp": from_unix(t)})
    return out


def parse_passwd(text: str) -> list[dict]:
    users = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        p = line.split(":")
        if len(p) < 7:
            continue
        users.append({"user": p[0], "uid": int(p[2]) if p[2].isdigit() else p[2], "gid": p[3], "gecos": p[4], "home": p[5], "shell": p[6],
                      "password_field": "x (shadowed)" if p[1] == "x" else ("EMPTY" if p[1] == "" else "inline hash present")})
    return users


HASH_IDS = {"1": "MD5-crypt", "2a": "bcrypt", "2b": "bcrypt", "2y": "bcrypt", "5": "SHA-256-crypt", "6": "SHA-512-crypt", "y": "yescrypt",
            "gy": "gost-yescrypt", "7": "scrypt"}


def parse_shadow(text: str) -> list[dict]:
    """Report account/password *status* only. Password hashes are never copied into results."""
    out = []
    for line in text.splitlines():
        p = line.split(":")
        if len(p) < 3 or not p[0]:
            continue
        pw = p[1]
        if pw in ("*", "!", "!!", "!*"):
            status, alg = "locked/no password", ""
        elif pw == "":
            status, alg = "EMPTY PASSWORD", ""
        else:
            locked = pw.startswith("!")
            m = re.match(r"!?\$([^$]+)\$", pw)
            alg = HASH_IDS.get(m.group(1), m.group(1)) if m else "DES/unknown"
            status = "password set (locked)" if locked else "password set"
        last = p[2]
        changed = None
        if last.isdigit():
            changed = (_dt.date(1970, 1, 1) + _dt.timedelta(days=int(last))).isoformat()
        out.append({"user": p[0], "status": status, "hash_algorithm": alg, "last_change": changed,
                    "max_days": p[4] if len(p) > 4 else "", "expire": p[7] if len(p) > 7 else ""})
    return out


def parse_crontab(text: str, source: str, system: bool) -> list[dict]:
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or re.match(r"^[A-Z_]+=", s):
            continue
        parts = s.split()
        if s.startswith("@"):
            sched, rest = parts[0], parts[1:]
        else:
            sched, rest = " ".join(parts[:5]), parts[5:]
        user = rest[0] if system and rest else ""
        cmd = " ".join(rest[1:] if system else rest)
        out.append({"source": source, "schedule": sched, "user": user, "command": cmd, "suspicious": bool(SUSPICIOUS_SHELL.search(cmd))})
    return out


def parse_unit(text: str) -> dict:
    d = {}
    for line in text.splitlines():
        if "=" in line and not line.strip().startswith(("#", ";")):
            k, v = line.split("=", 1)
            d.setdefault(k.strip(), v.strip())
    return d


def parse_history(text: str, path: str) -> list[dict]:
    out = []
    ts = None
    for i, line in enumerate(text.splitlines(), 1):
        if re.fullmatch(r"#\d{9,11}", line.strip()):
            ts = int(line.strip()[1:])
            continue
        m = re.match(r"^: (\d{9,11}):\d+;(.*)$", line)  # zsh extended history
        if m:
            ts, line = int(m.group(1)), m.group(2)
        if not line.strip():
            continue
        out.append({"file": path, "line": i, "command": line[:2000], "timestamp": from_unix(ts) if ts else None,
                    "suspicious": bool(SUSPICIOUS_SHELL.search(line))})
        ts = None
    return out


def parse_authorized_keys(text: str, path: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.search(r"(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-\S+)\s+(\S+)(?:\s+(.*))?$", s)
        if not m:
            continue
        opts = s[:m.start()].strip()
        import base64
        import hashlib
        try:
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(m.group(2))).digest()).decode().rstrip("=")
        except Exception:
            fp = ""
        out.append({"file": path, "type": m.group(1), "comment": m.group(3) or "", "options": opts, "fingerprint": fp,
                    "forced_command": "command=" in opts})
    return out
