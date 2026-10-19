"""Linux forensics: triage of an extracted/mounted Linux root (or single log/artifact files)."""
from __future__ import annotations

import datetime as _dt
import os
import stat
from collections import Counter, defaultdict
from pathlib import Path

from dft.core.safety import open_readonly
from dft.modules.linux_forensics import parsers as P
from dft.modules.threat_intelligence.ioc import classify_ip, extract_iocs
from dft.plugins.base import ForensicModule, Option

SRC = "linux"
STD_SUID_DIRS = ("usr/bin", "usr/sbin", "bin", "sbin", "usr/lib", "usr/libexec", "usr/lib64", "lib", "snap")


def _year_hint(p: Path) -> int:
    try:
        return _dt.datetime.fromtimestamp(p.stat().st_mtime, _dt.timezone.utc).year
    except OSError:
        return _dt.datetime.now().year


class LinuxTriage(ForensicModule):
    name = "linux.triage"
    title = "Linux system triage"
    category = "linux"
    description = ("Analyses an extracted/mounted Linux root or log collection: auth/secure logs (SSH, sudo, su, account changes), syslog, "
                   "systemd journal, wtmp/btmp/lastlog, users/groups/shadow status, sudoers, cron, systemd units, shell histories, "
                   "SSH keys/config, network configuration, SUID files, ld.so.preload and process snapshots.")
    input_types = ("directory", "log_file", "file")
    output_types = ("findings", "tables", "timeline", "iocs")
    options = (Option("max_journal_entries", "int", 200000, "Maximum journal entries per file"),
               Option("scan_suid", "bool", True, "Scan for SUID/SGID files outside standard directories"),
               Option("syslog_events", "bool", False, "Add every generic syslog line to the timeline (large)"))

    def run(self, ctx):
        r = self.new_result(ctx)
        self.r, self.ctx = r, ctx
        self.t = defaultdict(list)
        self.fail_by_ip = Counter()
        self.success_ips = defaultdict(list)
        self.tz = ctx.source_tz
        self.tzl = ctx.evidence.get("source_timezone")
        root = ctx.target
        if root.is_file():
            self._single_file(root)
        else:
            self._root(root)
        for ip, n in self.fail_by_ip.items():
            if n >= 10:
                r.add_finding("SSH brute force", f"{n} failed authentications from {ip}", "high", "interpretation", ip=ip, failures=n)
                if ip in self.success_ips:
                    r.add_finding("Successful login after brute force", f"{ip} logged in as {', '.join(sorted(set(self.success_ips[ip])))} after {n} failures",
                                  "critical", "interpretation", ip=ip)
        for name, rows in self.t.items():
            r.add_table(name, rows)
        r.summary = {k: len(v) for k, v in self.t.items()}
        if not self.t:
            r.status = "partial"
            r.warnings.append("no recognised Linux artifacts found")
        return r

    # ------------------------------------------------------------------
    def _single_file(self, p: Path):
        n = p.name.lower()
        if n.startswith(("wtmp", "btmp", "utmp")):
            self._utmp(p, "btmp" if n.startswith("btmp") else "wtmp")
        elif n.endswith(".journal") or n.endswith(".journal~"):
            self._journal(p)
        elif n in (".bash_history", ".zsh_history", ".history", ".sh_history", "fish_history"):
            self._history(p)
        elif n == "passwd":
            self._accounts(p.parent)
        else:
            self._log(p, auth=True)

    def _root(self, root: Path):
        ctx = self.ctx
        steps = [("os", self._os), ("accounts", lambda: self._accounts(root / "etc")), ("logs", lambda: self._logs(root)),
                 ("journal", lambda: [self._journal(j) for j in sorted((root / "var/log/journal").rglob("*.journal"))] if (root / "var/log/journal").is_dir() else None),
                 ("cron", lambda: self._cron(root)), ("systemd", lambda: self._systemd(root)), ("history", lambda: self._histories(root)),
                 ("ssh", lambda: self._ssh(root)), ("network", lambda: self._network(root)), ("persistence", lambda: self._preload(root)),
                 ("suid", lambda: self._suid(root) if ctx.opt("scan_suid") else None), ("proc", lambda: self._proc(root))]
        for i, (name, fn) in enumerate(steps):
            ctx.check_cancel()
            ctx.progress(i * 100 // len(steps), name)
            try:
                fn() if name != "os" else fn(root)
            except Exception as exc:
                self.r.warnings.append(f"{name}: {type(exc).__name__}: {exc}")

    def _os(self, root):
        info = {}
        for f in ("etc/os-release", "usr/lib/os-release"):
            p = root / f
            if p.is_file():
                for line in P.read_text(p).splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        info[k] = v.strip('"')
                break
        for f, k in (("etc/hostname", "hostname"), ("etc/timezone", "timezone"), ("etc/machine-id", "machine_id")):
            if (root / f).is_file():
                info[k] = P.read_text(root / f).strip()[:200]
        lt = root / "etc/localtime"
        if lt.is_symlink():
            info["localtime_link"] = os.readlink(lt)
        if info:
            self.t["system_info"] = [{"property": k, "value": v} for k, v in info.items()]
            self.r.add_finding("Linux system", f"{info.get('PRETTY_NAME', 'unknown distribution')} host {info.get('hostname', '?')}", "info", "extracted", **info)

    def _accounts(self, etc: Path):
        users = P.parse_passwd(P.read_text(etc / "passwd")) if (etc / "passwd").is_file() else []
        self.uid_names = {u["uid"]: u["user"] for u in users if isinstance(u["uid"], int)}
        shadow = {s["user"]: s for s in P.parse_shadow(P.read_text(etc / "shadow"))} if (etc / "shadow").is_file() else {}
        for u in users:
            s = shadow.get(u["user"], {})
            u.update({"password_status": s.get("status", ""), "hash_algorithm": s.get("hash_algorithm", ""), "password_last_change": s.get("last_change")})
            interactive = not u["shell"].endswith(("nologin", "false", "sync", "halt", "shutdown"))
            u["interactive_shell"] = interactive
            if u["uid"] == 0 and u["user"] != "root":
                self.r.add_finding("Additional UID 0 account", f"{u['user']} has UID 0 (root-equivalent backdoor indicator)", "critical", "interpretation")
            if s.get("status") == "EMPTY PASSWORD" and interactive:
                self.r.add_finding("Account with empty password", f"{u['user']} has an empty password and shell {u['shell']}", "high", "interpretation")
            if u["password_field"] == "inline hash present":
                self.r.add_finding("Password hash in /etc/passwd", f"{u['user']}", "high", "interpretation")
            if isinstance(u["uid"], int) and 0 < u["uid"] < 1000 and interactive and u["user"] not in ("sync", "shutdown", "halt"):
                self.r.add_finding("System account with login shell", f"{u['user']} (uid {u['uid']}) shell {u['shell']}", "low", "interpretation")
        self.t["users"] = users
        if (etc / "group").is_file():
            groups = []
            for line in P.read_text(etc / "group").splitlines():
                p = line.split(":")
                if len(p) >= 4:
                    groups.append({"group": p[0], "gid": p[2], "members": p[3]})
                    if p[0] in ("sudo", "wheel", "admin", "root", "docker", "lxd", "disk") and p[3]:
                        self.t["privileged_group_members"].append({"group": p[0], "members": p[3]})
            self.t["groups"] = groups
        for sp in [etc / "sudoers", *sorted((etc / "sudoers.d").glob("*"))] if (etc / "sudoers.d").is_dir() else [etc / "sudoers"]:
            if sp.is_file():
                for line in P.read_text(sp).splitlines():
                    s = line.strip()
                    if s and not s.startswith(("#", "Defaults")):
                        row = {"file": str(sp.name), "rule": s, "nopasswd": "NOPASSWD" in s}
                        self.t["sudoers"].append(row)
                        if "NOPASSWD" in s and "ALL" in s:
                            self.r.add_finding("Passwordless sudo", f"{sp.name}: {s}", "medium", "interpretation")

    def _logs(self, root: Path):
        logdir = root / "var/log"
        if not logdir.is_dir():
            return
        for p in sorted(logdir.iterdir()):
            n = p.name
            if not p.is_file():
                continue
            if n.startswith(("auth.log", "secure")):
                self._log(p, auth=True)
            elif n.startswith(("syslog", "messages", "kern.log", "daemon.log", "cron")):
                self._log(p, auth=False)
            elif n.startswith(("wtmp", "btmp")):
                self._utmp(p, "btmp" if n.startswith("btmp") else "wtmp")
            elif n == "lastlog":
                with open_readonly(p) as fh:
                    for x in P.parse_lastlog(fh.read(64 << 20), getattr(self, "uid_names", {})):
                        st = x.pop("stamp")
                        x["last_login"] = st.iso()
                        self.t["lastlog"].append(x)
                        self.r.add_event(st, f"{SRC}.lastlog", "lastlog", "last_login", f"{x['user'] or x['uid']} last login from {x['host'] or x['line']}", str(p))
        for sub in ("apache2", "httpd", "nginx"):
            d = logdir / sub
            if d.is_dir():
                for p in sorted(d.glob("access*")):
                    self._weblog(p)

    def _log(self, p: Path, auth: bool):
        try:
            text = P.read_text(p)
        except Exception as exc:
            self.r.warnings.append(f"{p}: {exc}")
            return
        for e in P.parse_syslog_lines(text, _year_hint(p), self.tz, self.tzl):
            c = P.classify_auth(e["msg"]) if auth or e["prog"] in ("sshd", "sudo", "su", "useradd", "usermod", "passwd", "groupadd", "userdel") else None
            if c:
                et, sev, d = c
                row = {"time": e["stamp"].iso(), "event": et, "host": e["host"], "program": e["prog"], "user": d.get("user", ""),
                       "source_ip": d.get("ip", ""), "detail": e["msg"][:500], "file": p.name, "line": e["line"]}
                self.t["auth_events"].append(row)
                self.r.add_event(e["stamp"], f"{SRC}.auth", p.name, et, e["msg"][:300], f"{p}:{e['line']}")
                ip = d.get("ip", "")
                if et in ("ssh_login_failure", "ssh_invalid_user", "auth_failure") and ip:
                    self.fail_by_ip[ip] += 1
                if et == "ssh_login_success" and ip:
                    self.success_ips[ip].append(d.get("user", ""))
                    if classify_ip(ip) in ("public", "documentation"):
                        self.r.add_ioc("ipv4" if "." in ip else "ipv6", ip, f"SSH login source ({d.get('user')})")
                if et == "sudo_command":
                    self.t["sudo_commands"].append({"time": e["stamp"].iso(), "user": d.get("user"), "run_as": d.get("target"), "pwd": d.get("pwd"),
                                                     "command": d.get("cmd")})
                    if P.SUSPICIOUS_SHELL.search(d.get("cmd", "")):
                        self.r.add_finding("Suspicious sudo command", f"{d.get('user')}: {d.get('cmd')}", "high", "interpretation", time=e["stamp"].iso())
                if et in ("user_created", "group_membership_added", "user_deleted", "su_failure", "sudo_failure"):
                    self.r.add_finding(et.replace("_", " ").capitalize(), f"{e['stamp'].iso()} {e['msg'][:200]}", sev, "extracted")
            elif self.ctx.opt("syslog_events"):
                self.r.add_event(e["stamp"], f"{SRC}.syslog", p.name, "log_entry", f"{e['prog']}: {e['msg'][:300]}", f"{p}:{e['line']}")
            if not auth and any(k in e["msg"] for k in ("segfault", "Out of memory", "promiscuous mode", "module verification failed", "tainting kernel")):
                self.r.add_finding("Notable kernel/system message", f"{e['stamp'].iso()} {e['msg'][:200]}", "low", "extracted", file=p.name)
        self.t["log_files"].append({"file": str(p), "type": "auth" if auth else "syslog", "size": p.stat().st_size})

    def _weblog(self, p: Path):
        import re
        rx = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]+) ([^ "]+)[^"]*" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?')
        for i, line in enumerate(P.read_text(p).splitlines(), 1):
            m = rx.match(line)
            if not m:
                continue
            try:
                d = _dt.datetime.strptime(m.group(2), "%d/%b/%Y:%H:%M:%S %z")
                st = P.Stamp(d.astimezone(_dt.timezone.utc), m.group(2), "s", "converted from offset in log")
            except ValueError:
                continue
            uri = m.group(4)
            susp = bool(re.search(r"(?i)(\.\./|union\s+select|<script|/etc/passwd|cmd=|exec=|\.php\?.*=(http|/)|wp-login|/\.env|/\.git|eval\()", uri))
            row = {"time": st.iso(), "client": m.group(1), "method": m.group(3), "uri": uri[:500], "status": m.group(5), "user_agent": (m.group(8) or "")[:200],
                   "suspicious": susp, "file": p.name}
            self.t["web_access"].append(row)
            if susp:
                self.r.add_event(st, f"{SRC}.web", p.name, "suspicious_web_request", f"{m.group(1)} {m.group(3)} {uri[:200]} -> {m.group(5)}", f"{p}:{i}")
        n = sum(1 for x in self.t["web_access"] if x["suspicious"])
        if n:
            self.r.add_finding("Suspicious web requests", f"{n} request(s) matching attack patterns in {p.name}", "medium", "interpretation")

    def _utmp(self, p: Path, kind: str):
        with open_readonly(p) as fh:
            recs = P.parse_utmp(fh.read(256 << 20))
        for x in recs:
            st = x.pop("stamp")
            x["time"] = st.iso()
            x["file"] = p.name
            self.t[kind].append(x)
            if kind == "btmp":
                if x["ip"] or x["host"]:
                    self.fail_by_ip[x["ip"] or x["host"]] += 1
                self.r.add_event(st, f"{SRC}.btmp", p.name, "failed_login", f"failed login {x['user']} from {x['host'] or x['ip']}", str(p))
            elif x["type"] in ("USER_PROCESS", "BOOT_TIME", "DEAD_PROCESS") and (x["user"] or x["type"] == "BOOT_TIME"):
                et = {"USER_PROCESS": "login", "BOOT_TIME": "boot", "DEAD_PROCESS": "logout"}[x["type"]]
                self.r.add_event(st, f"{SRC}.wtmp", p.name, et, f"{et} {x['user']} {x['line']} {x['host']}".strip(), str(p))
                if et == "login" and x["ip"] and classify_ip(x["ip"]) in ("public", "documentation"):
                    self.r.add_ioc("ipv4" if "." in x["ip"] else "ipv6", x["ip"], f"wtmp login {x['user']}")

    def _journal(self, p: Path):
        try:
            n = 0
            for e in P.journal_entries(p, int(self.ctx.opt("max_journal_entries"))):
                n += 1
                c = P.classify_auth(e["msg"])
                row = {"time": e["stamp"].iso(), "unit": e["unit"], "program": e["prog"], "pid": e["pid"], "priority": e["priority"], "message": e["msg"][:1000]}
                self.t["journal"].append(row)
                if c:
                    self.r.add_event(e["stamp"], f"{SRC}.journal", e["prog"] or "journal", c[0], e["msg"][:300], str(p))
                    if c[0] in ("ssh_login_failure", "ssh_invalid_user") and c[2].get("ip"):
                        self.fail_by_ip[c[2]["ip"]] += 1
                    if c[0] == "ssh_login_success" and c[2].get("ip"):
                        self.success_ips[c[2]["ip"]].append(c[2].get("user", ""))
            self.t["log_files"].append({"file": str(p), "type": "journal", "entries": n})
        except Exception as exc:
            self.r.warnings.append(f"journal {p.name}: {exc}")

    def _cron(self, root: Path):
        srcs = [(root / "etc/crontab", True)] + [(f, True) for f in sorted((root / "etc/cron.d").glob("*")) if f.is_file()] if (root / "etc/cron.d").is_dir() else [(root / "etc/crontab", True)]
        for d in ("var/spool/cron/crontabs", "var/spool/cron"):
            if (root / d).is_dir():
                srcs += [(f, False) for f in sorted((root / d).iterdir()) if f.is_file()]
        for f, system in srcs:
            if not f.is_file():
                continue
            for row in P.parse_crontab(P.read_text(f), str(f.relative_to(root)), system):
                if not system:
                    row["user"] = f.name
                self.t["cron_jobs"].append(row)
                if row["suspicious"]:
                    self.r.add_finding("Suspicious cron job", f"{row['source']}: {row['schedule']} {row['command']}", "high", "interpretation")
                    for i in extract_iocs(row["command"]):
                        self.r.add_ioc(i["type"], i["value"], f"cron {row['source']}")
        for d in ("etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly", "etc/cron.monthly"):
            if (root / d).is_dir():
                for f in sorted((root / d).iterdir()):
                    if f.is_file():
                        self.t["cron_scripts"].append({"dir": d, "script": f.name, "mtime": P.from_unix(f.stat().st_mtime).iso()})

    def _systemd(self, root: Path):
        dirs = ["etc/systemd/system", "usr/lib/systemd/system", "lib/systemd/system", "run/systemd/system"]
        homes = [h for h in (root / "home").glob("*")] if (root / "home").is_dir() else []
        dirs += [str((h / ".config/systemd/user").relative_to(root)) for h in homes] + ["root/.config/systemd/user"]
        for d in dirs:
            base = root / d
            if not base.is_dir():
                continue
            vendor = d.startswith(("usr/lib", "lib/"))
            for f in sorted(base.rglob("*.service")):
                if f.is_symlink() or not f.is_file():
                    continue
                u = P.parse_unit(P.read_text(f, 1 << 20))
                exec_start = u.get("ExecStart", "")
                st = P.from_unix(f.stat().st_mtime)
                row = {"unit": f.name, "location": d, "exec_start": exec_start, "user": u.get("User", ""), "description": u.get("Description", ""),
                       "mtime": st.iso(), "vendor": vendor}
                susp = bool(P.SUSPICIOUS_SHELL.search(exec_start) or any(x in exec_start for x in ("/tmp/", "/dev/shm/", "/var/tmp/", "/home/")))
                row["suspicious"] = susp
                if not vendor or susp:
                    self.t["systemd_units"].append(row)
                if not vendor:
                    self.r.add_event(st, f"{SRC}.systemd", "unit file", "unit_file_modified", f"{f.name} ExecStart={exec_start[:200]}", str(f))
                if susp:
                    self.r.add_finding("Suspicious systemd service", f"{d}/{f.name}: ExecStart={exec_start}", "high", "interpretation")

    def _histories(self, root: Path):
        homes = [root / "root"] + (sorted((root / "home").iterdir()) if (root / "home").is_dir() else [])
        for h in homes:
            for n in (".bash_history", ".zsh_history", ".sh_history", ".history", ".python_history", ".mysql_history", ".lesshst"):
                self._history(h / n)
            fh = h / ".local/share/fish/fish_history"
            if fh.is_file():
                self._history(fh)

    def _history(self, p: Path):
        if not p.is_file():
            return
        rows = P.parse_history(P.read_text(p, 64 << 20), str(p))
        if p.stat().st_size == 0:
            self.r.add_finding("Empty shell history", f"{p} is empty (cleared or symlinked to /dev/null?)", "low", "interpretation")
        for x in rows:
            st = x.pop("timestamp")
            x["time"] = st.iso() if st else ""
            self.t["shell_history"].append(x)
            if st:
                self.r.add_event(st, f"{SRC}.history", p.name, "command_executed", x["command"][:300], f"{p}:{x['line']}")
            if x["suspicious"]:
                self.r.add_finding("Suspicious shell command", f"{p.parent.name}: {x['command'][:300]}", "high", "interpretation", file=str(p), line=x["line"])
                for i in extract_iocs(x["command"]):
                    self.r.add_ioc(i["type"], i["value"], f"shell history {p}")

    def _ssh(self, root: Path):
        homes = [root / "root"] + (sorted((root / "home").iterdir()) if (root / "home").is_dir() else [])
        for h in homes:
            for n in ("authorized_keys", "authorized_keys2"):
                p = h / ".ssh" / n
                if p.is_file():
                    for k in P.parse_authorized_keys(P.read_text(p), str(p.relative_to(root))):
                        k["mtime"] = P.from_unix(p.stat().st_mtime).iso()
                        self.t["authorized_keys"].append(k)
                        if k["forced_command"]:
                            self.r.add_finding("authorized_keys with forced command", f"{k['file']}: {k['options'][:200]}", "medium", "interpretation")
                    self.r.add_event(P.from_unix(p.stat().st_mtime), f"{SRC}.ssh", "authorized_keys", "file_modified", f"{p.relative_to(root)} modified", str(p))
            kh = h / ".ssh/known_hosts"
            if kh.is_file():
                for line in P.read_text(kh).splitlines():
                    if line.strip() and not line.startswith("#"):
                        self.t["known_hosts"].append({"file": str(kh.relative_to(root)), "host": line.split()[0][:200]})
        cfg = root / "etc/ssh/sshd_config"
        if cfg.is_file():
            for line in P.read_text(cfg).splitlines():
                s = line.strip()
                if s and not s.startswith("#"):
                    self.t["sshd_config"].append({"setting": s})
                    if s.lower().startswith("permitrootlogin") and s.split()[-1].lower() == "yes":
                        self.r.add_finding("SSH root login permitted", s, "medium", "interpretation")
                    if s.lower().startswith("permitemptypasswords") and s.split()[-1].lower() == "yes":
                        self.r.add_finding("SSH empty passwords permitted", s, "high", "interpretation")

    def _network(self, root: Path):
        hosts = root / "etc/hosts"
        if hosts.is_file():
            for line in P.read_text(hosts).splitlines():
                s = line.split("#")[0].strip()
                if not s:
                    continue
                parts = s.split()
                default = parts[0] in ("127.0.0.1", "::1", "127.0.1.1", "fe00::0", "ff00::0", "ff02::1", "ff02::2")
                self.t["hosts_file"].append({"ip": parts[0], "names": " ".join(parts[1:]), "non_default": not default})
                if not default:
                    self.r.add_finding("Custom /etc/hosts entry", s, "low", "extracted")
        for f in ("etc/resolv.conf", "etc/network/interfaces", "etc/hostname"):
            p = root / f
            if p.is_file():
                for line in P.read_text(p).splitlines():
                    if line.strip() and not line.strip().startswith("#"):
                        self.t["network_config"].append({"file": f, "line": line.strip()})
        for d in ("etc/netplan", "etc/NetworkManager/system-connections", "etc/sysconfig/network-scripts"):
            base = root / d
            if base.is_dir():
                for p in sorted(base.iterdir()):
                    if p.is_file():
                        for line in P.read_text(p, 1 << 20).splitlines():
                            l = line.strip()
                            if any(l.lower().startswith(k) for k in ("ssid", "id=", "address", "gateway", "dns", "ipaddr", "type=", "interface-name", "- ")) \
                                    and "psk" not in l.lower() and "password" not in l.lower():
                                self.t["network_config"].append({"file": f"{d}/{p.name}", "line": l})

    def _preload(self, root: Path):
        p = root / "etc/ld.so.preload"
        if p.is_file() and P.read_text(p).strip():
            self.r.add_finding("/etc/ld.so.preload present", f"preloaded libraries: {P.read_text(p).strip()[:300]} (userland rootkit indicator)",
                               "high", "interpretation")
        for f in ("etc/rc.local", "etc/profile", "etc/bash.bashrc"):
            q = root / f
            if q.is_file():
                for i, line in enumerate(P.read_text(q).splitlines(), 1):
                    if P.SUSPICIOUS_SHELL.search(line):
                        self.r.add_finding("Suspicious startup script content", f"{f}:{i}: {line.strip()[:200]}", "high", "interpretation")

    def _suid(self, root: Path):
        n = 0
        for dirpath, dirnames, files in os.walk(root):
            rel = os.path.relpath(dirpath, root)
            if rel.startswith(("proc", "sys", "dev", "run")):
                dirnames[:] = []
                continue
            for f in files:
                n += 1
                if n > 500000:
                    return
                p = Path(dirpath) / f
                try:
                    st = p.lstat()
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    std = rel.startswith(STD_SUID_DIRS)
                    row = {"path": str(p.relative_to(root)), "mode": stat.filemode(st.st_mode), "uid": st.st_uid, "standard_location": std,
                           "mtime": P.from_unix(st.st_mtime).iso()}
                    self.t["suid_sgid_files"].append(row)
                    if not std:
                        self.r.add_finding("SUID/SGID file in unusual location", row["path"], "high", "interpretation")

    def _proc(self, root: Path):
        proc = root / "proc"
        if not proc.is_dir():
            return
        live = root.resolve() == Path("/")
        for d in sorted(proc.iterdir(), key=lambda x: int(x.name) if x.name.isdigit() else 0):
            if not d.name.isdigit():
                continue
            try:
                cmd = (d / "cmdline").read_bytes().replace(b"\x00", b" ").decode(errors="replace").strip()
                status = {l.split(":", 1)[0]: l.split(":", 1)[1].strip() for l in (d / "status").read_text().splitlines() if ":" in l}
                exe = os.readlink(d / "exe") if live and (d / "exe").exists() else ""
            except (OSError, PermissionError):
                continue
            row = {"pid": int(d.name), "ppid": status.get("PPid"), "name": status.get("Name"), "uid": status.get("Uid", "").split("\t")[0],
                   "cmdline": cmd[:1000], "exe": exe, "deleted_exe": exe.endswith("(deleted)")}
            self.t["processes"].append(row)
            if row["deleted_exe"] or any(x in exe for x in ("/tmp/", "/dev/shm/")):
                self.r.add_finding("Process running from deleted/temporary binary", f"pid {d.name}: {exe}", "high", "interpretation")
        if live:
            self.r.warnings.append("process information was collected from the LIVE analysis host (/proc), not from evidence")


MODULES = [LinuxTriage]
