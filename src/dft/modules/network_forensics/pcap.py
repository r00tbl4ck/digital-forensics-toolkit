"""Offline PCAP/PCAPNG parsing with dpkt (no capture privileges required)."""
from __future__ import annotations

import hashlib
import socket
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field

import dpkt

from dft.core.safety import open_readonly

WELL_KNOWN = {20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP",
              80: "HTTP", 88: "Kerberos", 110: "POP3", 123: "NTP", 135: "MS-RPC", 137: "NetBIOS-NS", 138: "NetBIOS-DGM",
              139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog",
              587: "SMTP-submission", 636: "LDAPS", 853: "DoT", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN",
              1433: "MSSQL", 1900: "SSDP", 3306: "MySQL", 3389: "RDP", 4444: "Metasploit-default", 5060: "SIP", 5353: "mDNS",
              5355: "LLMNR", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 5986: "WinRM-TLS", 6667: "IRC", 8080: "HTTP-alt",
              8443: "HTTPS-alt", 9001: "Tor-ORPort", 9030: "Tor-DirPort", 9050: "Tor-SOCKS", 9150: "Tor-Browser"}
SUSPICIOUS_PORTS = {4444, 1337, 31337, 6667, 6666, 9001, 9030, 9050, 9150, 5555, 12345, 23}
GREASE = {0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa}


def ip_str(b: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET6 if len(b) == 16 else socket.AF_INET, b)


def open_capture(path):
    fh = open_readonly(path)
    magic = fh.read(4)
    fh.seek(0)
    if magic == b"\x0a\x0d\x0d\x0a":
        return fh, dpkt.pcapng.Reader(fh)
    return fh, dpkt.pcap.Reader(fh)


def l3_from_frame(buf: bytes, linktype: int):
    if linktype == dpkt.pcap.DLT_EN10MB:
        eth = dpkt.ethernet.Ethernet(buf)
        return eth.data, eth
    if linktype in (dpkt.pcap.DLT_RAW, 101, 228, 229, 12, 14):
        v = buf[0] >> 4
        return (dpkt.ip6.IP6(buf) if v == 6 else dpkt.ip.IP(buf)), None
    if linktype == 113:  # Linux cooked SLL
        sll = dpkt.sll.SLL(buf)
        return sll.data, None
    if linktype == 276:  # SLL2
        proto = struct.unpack(">H", buf[0:2])[0]
        payload = buf[20:]
        return (dpkt.ip6.IP6(payload) if proto == 0x86DD else dpkt.ip.IP(payload)), None
    if linktype in (0, 108):  # BSD loopback / null
        fam = struct.unpack("<I", buf[:4])[0]
        payload = buf[4:]
        return (dpkt.ip6.IP6(payload) if fam in (24, 28, 30) else dpkt.ip.IP(payload)), None
    return None, None


def parse_client_hello(data: bytes) -> dict | None:
    """Parse a TLS ClientHello record; return SNI, version, JA3 string/hash."""
    try:
        if len(data) < 6 or data[0] != 0x16 or data[5] != 0x01:
            return None
        hs = data[5:]
        ln = int.from_bytes(hs[1:4], "big")
        body = hs[4:4 + ln]
        ver = struct.unpack(">H", body[0:2])[0]
        p = 2 + 32
        sid_len = body[p]
        p += 1 + sid_len
        cs_len = struct.unpack(">H", body[p:p + 2])[0]
        p += 2
        ciphers = [struct.unpack(">H", body[p + i:p + i + 2])[0] for i in range(0, cs_len, 2)]
        p += cs_len
        comp_len = body[p]
        p += 1 + comp_len
        exts, sni, curves, pf, alpn = [], None, [], [], []
        if p + 2 <= len(body):
            ext_total = struct.unpack(">H", body[p:p + 2])[0]
            p += 2
            end = p + ext_total
            while p + 4 <= end:
                et, el = struct.unpack(">HH", body[p:p + 4])
                ed = body[p + 4:p + 4 + el]
                exts.append(et)
                if et == 0 and len(ed) > 5:
                    nl = struct.unpack(">H", ed[3:5])[0]
                    sni = ed[5:5 + nl].decode("ascii", "replace")
                elif et == 10 and len(ed) >= 2:
                    curves = [struct.unpack(">H", ed[2 + i:4 + i])[0] for i in range(0, struct.unpack(">H", ed[:2])[0], 2)]
                elif et == 11 and ed:
                    pf = list(ed[1:1 + ed[0]])
                elif et == 16 and len(ed) > 2:
                    q = 2
                    while q < len(ed):
                        n = ed[q]
                        alpn.append(ed[q + 1:q + 1 + n].decode("ascii", "replace"))
                        q += 1 + n
                p += 4 + el
        f = lambda xs: "-".join(str(x) for x in xs if x not in GREASE)
        ja3 = f"{ver},{f(ciphers)},{f(exts)},{f(curves)},{f(pf)}"
        return {"sni": sni, "client_version": hex(ver), "ja3": ja3, "ja3_md5": hashlib.md5(ja3.encode()).hexdigest(),
                "alpn": ",".join(alpn), "cipher_count": len(ciphers)}
    except (IndexError, struct.error):
        return None


def parse_server_hello(data: bytes) -> dict | None:
    try:
        if len(data) < 6 or data[0] != 0x16 or data[5] != 0x02:
            return None
        body = data[9:]
        ver = struct.unpack(">H", body[0:2])[0]
        p = 34
        p += 1 + body[p]
        cipher = struct.unpack(">H", body[p:p + 2])[0]
        p += 3
        exts = []
        sel_ver = None
        if p + 2 <= len(body):
            total = struct.unpack(">H", body[p:p + 2])[0]
            p += 2
            end = p + total
            while p + 4 <= end:
                et, el = struct.unpack(">HH", body[p:p + 4])
                if et == 43 and el == 2:
                    sel_ver = struct.unpack(">H", body[p + 4:p + 6])[0]
                exts.append(et)
                p += 4 + el
        ja3s = f"{ver},{cipher},{'-'.join(str(e) for e in exts)}"
        return {"server_version": hex(sel_ver or ver), "cipher": hex(cipher), "ja3s_md5": hashlib.md5(ja3s.encode()).hexdigest()}
    except (IndexError, struct.error):
        return None


@dataclass
class Conv:
    proto: str
    a: str
    ap: int
    b: str
    bp: int
    first: float
    last: float
    packets: int = 0
    bytes_ab: int = 0
    bytes_ba: int = 0
    syn: int = 0
    synack: int = 0
    rst: int = 0
    fin: int = 0
    app: set = field(default_factory=set)


def analyze_capture(path, max_packets_table=100000, progress=None, cancelled=None) -> dict:
    fh, reader = open_capture(path)
    linktype = reader.datalink()
    packets, dns_rows, dns_answers, http_rows, tls_rows, creds, errors = [], [], [], [], [], [], []
    convs: dict[tuple, Conv] = {}
    proto_count, talkers, received, ports, per_min = Counter(), Counter(), Counter(), Counter(), Counter()
    total_bytes = n = 0
    first_ts = last_ts = None
    syn_targets = defaultdict(set)
    icmp_big = []
    size_hint = None
    try:
        import os
        size_hint = os.fstat(fh.fileno()).st_size
    except Exception:
        pass
    try:
        for ts, buf in reader:
            n += 1
            if cancelled and n % 5000 == 0 and cancelled():
                break
            if progress and n % 5000 == 0 and size_hint:
                try:
                    progress(min(95, int(fh.tell() * 95 / size_hint)), f"{n} packets")
                except Exception:
                    pass
            total_bytes += len(buf)
            first_ts = ts if first_ts is None else first_ts
            last_ts = ts
            per_min[int(ts // 60) * 60] += len(buf)
            try:
                ip, eth = l3_from_frame(buf, linktype)
            except (dpkt.UnpackError, IndexError, ValueError, struct.error) as exc:
                errors.append({"packet": n, "error": f"link-layer: {exc}"})
                continue
            if eth is not None and isinstance(ip, dpkt.arp.ARP):
                proto_count["ARP"] += 1
                if len(packets) < max_packets_table:
                    packets.append({"no": n, "ts": ts, "src": ip_str(ip.spa), "dst": ip_str(ip.tpa), "proto": "ARP", "sport": None,
                                    "dport": None, "length": len(buf), "info": "request" if ip.op == 1 else "reply"})
                continue
            if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                proto_count[type(ip).__name__ if ip is not None else "unknown-l2"] += 1
                continue
            src, dst = ip_str(ip.src), ip_str(ip.dst)
            l4 = ip.data
            sport = dport = None
            proto = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}.get(ip.p if isinstance(ip, dpkt.ip.IP) else ip.nxt, f"IP-{getattr(ip, 'p', getattr(ip, 'nxt', '?'))}")
            info, app = "", None
            payload = b""
            flags = 0
            if isinstance(l4, dpkt.tcp.TCP):
                sport, dport, payload, flags = l4.sport, l4.dport, bytes(l4.data), l4.flags
                if flags & dpkt.tcp.TH_SYN and not flags & dpkt.tcp.TH_ACK:
                    syn_targets[src].add((dst, dport))
                info = "".join(c for f, c in ((dpkt.tcp.TH_SYN, "S"), (dpkt.tcp.TH_ACK, "A"), (dpkt.tcp.TH_FIN, "F"),
                                              (dpkt.tcp.TH_RST, "R"), (dpkt.tcp.TH_PUSH, "P")) if flags & f)
            elif isinstance(l4, dpkt.udp.UDP):
                sport, dport, payload = l4.sport, l4.dport, bytes(l4.data)
            elif isinstance(l4, (dpkt.icmp.ICMP,)):
                info = f"type {l4.type} code {l4.code}"
                if len(l4.data) > 600:
                    icmp_big.append({"ts": ts, "src": src, "dst": dst, "size": len(l4.data)})
            # ---------------- application layer
            if payload:
                if 53 in (sport, dport) or 5353 in (sport, dport) or 5355 in (sport, dport):
                    try:
                        d = dpkt.dns.DNS(payload if proto == "UDP" else payload[2:])
                        app = "DNS"
                        for q in d.qd:
                            qtype = {1: "A", 28: "AAAA", 5: "CNAME", 16: "TXT", 15: "MX", 12: "PTR", 2: "NS", 33: "SRV", 255: "ANY", 65: "HTTPS"}.get(q.type, str(q.type))
                            if d.qr == dpkt.dns.DNS_Q:
                                dns_rows.append({"ts": ts, "client": src, "server": dst, "query": q.name, "qtype": qtype, "id": d.id})
                                info = f"DNS query {qtype} {q.name}"
                            else:
                                info = f"DNS response {q.name} rcode={d.rcode}"
                                if d.rcode == 3:
                                    dns_answers.append({"ts": ts, "query": q.name, "type": "NXDOMAIN", "answer": "", "ttl": None, "server": src})
                        if d.qr == dpkt.dns.DNS_R:
                            for an in d.an:
                                if an.type == 1:
                                    ans, typ = ip_str(an.rdata), "A"
                                elif an.type == 28:
                                    ans, typ = ip_str(an.rdata), "AAAA"
                                elif an.type == 5:
                                    ans, typ = an.cname, "CNAME"
                                elif an.type == 16:
                                    ans, typ = " ".join(t.decode("latin-1") if isinstance(t, bytes) else str(t) for t in getattr(an, "text", [])), "TXT"
                                else:
                                    ans, typ = repr(an.rdata[:64]), str(an.type)
                                dns_answers.append({"ts": ts, "query": an.name, "type": typ, "answer": ans, "ttl": an.ttl, "server": src})
                    except (dpkt.UnpackError, IndexError, struct.error, ValueError):
                        pass
                elif proto == "TCP" and payload[:4] in (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"OPTI", b"CONN", b"PATC"):
                    try:
                        req = dpkt.http.Request(payload)
                        app = "HTTP"
                        host = req.headers.get("host", dst)
                        row = {"ts": ts, "client": src, "server": dst, "port": dport, "method": req.method, "host": host, "uri": req.uri,
                               "user_agent": req.headers.get("user-agent", ""), "referer": req.headers.get("referer", ""),
                               "content_type": req.headers.get("content-type", ""), "body_bytes": len(req.body or b"")}
                        auth = req.headers.get("authorization", "")
                        if auth.lower().startswith("basic "):
                            import base64
                            try:
                                user = base64.b64decode(auth[6:]).decode("latin-1").split(":", 1)[0]
                            except Exception:
                                user = "?"
                            creds.append({"ts": ts, "protocol": "HTTP Basic", "client": src, "server": dst, "username": user,
                                          "note": "password present in cleartext (not stored by DFT)"})
                        http_rows.append(row)
                        info = f"{req.method} http://{host}{req.uri}"
                    except (dpkt.UnpackError, ValueError):
                        info = payload[:60].decode("latin-1", "replace")
                elif proto == "TCP" and payload[:5] == b"HTTP/":
                    try:
                        resp = dpkt.http.Response(payload)
                        app = "HTTP"
                        body = resp.body or b""
                        info = f"HTTP {resp.status} {resp.headers.get('content-type', '')}"
                        if http_rows:
                            for hr in reversed(http_rows[-50:]):
                                if hr["client"] == dst and hr["server"] == src and "status" not in hr:
                                    hr["status"] = resp.status
                                    hr["response_type"] = resp.headers.get("content-type", "")
                                    hr["response_mz"] = body[:2] == b"MZ"
                                    hr["response_sha256"] = hashlib.sha256(body).hexdigest() if body else ""
                                    break
                    except (dpkt.UnpackError, ValueError):
                        info = "HTTP response (partial)"
                elif proto == "TCP" and payload[:1] == b"\x16":
                    ch = parse_client_hello(payload)
                    if ch:
                        app = "TLS"
                        tls_rows.append({"ts": ts, "client": src, "server": dst, "port": dport, **ch})
                        info = f"TLS ClientHello SNI={ch['sni']}"
                    else:
                        sh = parse_server_hello(payload)
                        if sh:
                            app = "TLS"
                            info = f"TLS ServerHello {sh['server_version']} cipher {sh['cipher']}"
                            for tr in reversed(tls_rows[-50:]):
                                if tr["client"] == dst and tr["server"] == src and "ja3s_md5" not in tr:
                                    tr.update(sh)
                                    break
                elif proto == "TCP" and (dport in (21, 23, 110, 143, 25) or sport in (21, 23, 110, 143, 25)):
                    app = WELL_KNOWN.get(dport) or WELL_KNOWN.get(sport)
                    line = payload[:200].decode("latin-1", "replace").strip()
                    info = line[:80]
                    up = line.upper()
                    if up.startswith(("USER ", "PASS ", "LOGIN ", "AUTH ")) and dport in (21, 110, 143, 25):
                        if up.startswith("USER ") or up.startswith("LOGIN "):
                            creds.append({"ts": ts, "protocol": app, "client": src, "server": dst, "username": line.split()[1] if len(line.split()) > 1 else "",
                                          "note": "cleartext authentication"})
                elif proto == "TCP" and payload[:4] == b"SSH-":
                    app = "SSH"
                    info = payload[:60].decode("latin-1", "replace").strip()
            app = app or WELL_KNOWN.get(dport if dport is not None and (sport is None or dport < sport) else sport, None)
            proto_count[app or proto] += 1
            talkers[src] += len(buf)
            received[dst] += len(buf)
            if dport is not None:
                ports[(proto, min(sport, dport) if sport < 1024 or dport < 1024 else dport)] += 1
            if sport is not None:
                a, b = sorted([(src, sport), (dst, dport)])
                key = (proto, a, b)
                c = convs.get(key)
                if c is None:
                    # orient the conversation from the initiator: first packet's source
                    c = convs[key] = Conv(proto, src, sport, dst, dport, ts, ts)
                c.last = ts
                c.packets += 1
                if src == c.a and sport == c.ap:
                    c.bytes_ab += len(buf)
                else:
                    c.bytes_ba += len(buf)
                if proto == "TCP":
                    c.syn += bool(flags & dpkt.tcp.TH_SYN and not flags & dpkt.tcp.TH_ACK)
                    c.synack += bool(flags & dpkt.tcp.TH_SYN and flags & dpkt.tcp.TH_ACK)
                    c.rst += bool(flags & dpkt.tcp.TH_RST)
                    c.fin += bool(flags & dpkt.tcp.TH_FIN)
                if app:
                    c.app.add(app)
            if len(packets) < max_packets_table:
                packets.append({"no": n, "ts": ts, "src": src, "dst": dst, "proto": app or proto, "sport": sport, "dport": dport,
                                "length": len(buf), "info": info})
    except (dpkt.NeedData, dpkt.UnpackError, ValueError, struct.error) as exc:
        errors.append({"packet": n + 1, "error": f"capture truncated or corrupt: {exc}"})
    finally:
        fh.close()
    return {"linktype": linktype, "packet_count": n, "total_bytes": total_bytes, "first_ts": first_ts, "last_ts": last_ts,
            "packets": packets, "dns_queries": dns_rows, "dns_answers": dns_answers, "http": http_rows, "tls": tls_rows,
            "credentials": creds, "conversations": list(convs.values()), "protocols": proto_count, "talkers": talkers, "received": received,
            "ports": ports, "per_minute": per_min, "syn_targets": syn_targets, "icmp_large": icmp_big, "errors": errors}
