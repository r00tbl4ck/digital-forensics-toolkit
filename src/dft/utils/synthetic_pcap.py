"""Synthetic PCAP generation (dpkt) with known benign and suspicious traffic patterns."""
from __future__ import annotations

import io
import socket
import struct

import dpkt


def _ip(a):
    return socket.inet_aton(a)


def _eth(ip_pkt):
    return bytes(dpkt.ethernet.Ethernet(src=b"\x02\x00\x00\x00\x00\x01", dst=b"\x02\x00\x00\x00\x00\x02",
                                        type=dpkt.ethernet.ETH_TYPE_IP, data=ip_pkt))


def _tcp(src, dst, sport, dport, flags, payload=b"", seq=1000, ack=0):
    t = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack, data=payload)
    ip = dpkt.ip.IP(src=_ip(src), dst=_ip(dst), p=dpkt.ip.IP_PROTO_TCP, data=t)
    ip.len = len(ip)
    return _eth(ip)


def _udp(src, dst, sport, dport, payload):
    u = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    u.ulen = len(u)
    ip = dpkt.ip.IP(src=_ip(src), dst=_ip(dst), p=dpkt.ip.IP_PROTO_UDP, data=u)
    ip.len = len(ip)
    return _eth(ip)


def _dns_query(name, qid, qtype=dpkt.dns.DNS_A):
    d = dpkt.dns.DNS(id=qid, qr=dpkt.dns.DNS_Q, opcode=dpkt.dns.DNS_QUERY, rd=1)
    d.qd = [dpkt.dns.DNS.Q(name=name, type=qtype, cls=dpkt.dns.DNS_IN)]
    return bytes(d)


def _dns_answer(name, qid, ip):
    d = dpkt.dns.DNS(id=qid, qr=dpkt.dns.DNS_R, opcode=dpkt.dns.DNS_QUERY, rd=1, ra=1)
    d.qd = [dpkt.dns.DNS.Q(name=name, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN)]
    d.an = [dpkt.dns.DNS.RR(name=name, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN, ttl=300, rdata=_ip(ip))]
    return bytes(d)


def _client_hello(sni: str) -> bytes:
    host = sni.encode()
    sni_ext = struct.pack(">HHHBH", 0, len(host) + 5, len(host) + 3, 0, len(host)) + host
    groups = struct.pack(">HHHHH", 10, 6, 4, 0x001d, 0x0017)
    pf = struct.pack(">HHBB", 11, 2, 1, 0)
    exts = sni_ext + groups + pf
    ciphers = [0x1301, 0x1302, 0xc02f, 0xc030]
    body = struct.pack(">H", 0x0303) + b"\x11" * 32 + b"\x00" + struct.pack(">H", len(ciphers) * 2) + \
        b"".join(struct.pack(">H", c) for c in ciphers) + b"\x01\x00" + struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def build_demo_pcap() -> bytes:
    buf = io.BytesIO()
    w = dpkt.pcap.Writer(buf, linktype=dpkt.pcap.DLT_EN10MB)
    t0 = 1718000000.0  # 2024-06-10T06:13:20Z
    victim, dns_srv, c2, web = "10.0.0.23", "10.0.0.1", "203.0.113.66", "198.51.100.10"
    # DNS lookup of the C2 domain
    w.writepkt(_udp(victim, dns_srv, 53001, 53, _dns_query("update-check.example.com", 0x1111)), t0)
    w.writepkt(_udp(dns_srv, victim, 53, 53001, _dns_answer("update-check.example.com", 0x1111, web)), t0 + 0.02)
    # HTTP download of an executable
    req = (b"GET /files/invoice.exe HTTP/1.1\r\nHost: update-check.example.com\r\nUser-Agent: Microsoft BITS/7.8\r\n"
           b"Authorization: Basic YWRtaW46UzNjcjN0IQ==\r\n\r\n")
    w.writepkt(_tcp(victim, web, 49710, 80, dpkt.tcp.TH_SYN), t0 + 0.1)
    w.writepkt(_tcp(web, victim, 80, 49710, dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK), t0 + 0.12)
    w.writepkt(_tcp(victim, web, 49710, 80, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, req, 1001, 1), t0 + 0.13)
    body = b"MZ" + b"\x90" * 200
    resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    w.writepkt(_tcp(web, victim, 80, 49710, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, resp, 1, 1001 + len(req)), t0 + 0.2)
    # TLS to a high-entropy (DGA-like) domain
    sni = "xk7q9vz2mf4lp8rt0wnb3hcy.top"
    w.writepkt(_udp(victim, dns_srv, 53002, 53, _dns_query(sni, 0x2222)), t0 + 5)
    w.writepkt(_udp(dns_srv, victim, 53, 53002, _dns_answer(sni, 0x2222, c2)), t0 + 5.02)
    # beaconing: 8 connections to C2:8443 every 60s (+-1s) each with a ClientHello
    for i in range(8):
        ts = t0 + 10 + i * 60 + (0.5 if i % 2 else -0.4)
        sp = 50000 + i
        w.writepkt(_tcp(victim, c2, sp, 8443, dpkt.tcp.TH_SYN), ts)
        w.writepkt(_tcp(c2, victim, 8443, sp, dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK), ts + 0.05)
        w.writepkt(_tcp(victim, c2, sp, 8443, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, _client_hello(sni)), ts + 0.06)
        w.writepkt(_tcp(victim, c2, sp, 8443, dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK), ts + 0.5)
    # FTP cleartext login
    w.writepkt(_tcp(victim, "198.51.100.20", 49800, 21, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, b"USER backup\r\n"), t0 + 300)
    w.writepkt(_tcp(victim, "198.51.100.20", 49800, 21, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, b"PASS hunter2\r\n"), t0 + 300.5)
    # Port scan from an internal host
    for p in range(20, 45):
        w.writepkt(_tcp("10.0.0.99", "10.0.0.5", 40000, p, dpkt.tcp.TH_SYN), t0 + 400 + p * 0.01)
    # Connection to Metasploit default port
    w.writepkt(_tcp(victim, c2, 51000, 4444, dpkt.tcp.TH_SYN), t0 + 500)
    return buf.getvalue()
