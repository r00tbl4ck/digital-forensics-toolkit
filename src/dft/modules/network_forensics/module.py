"""Network forensics module: PCAP/PCAPNG analysis with detections and timeline."""
from __future__ import annotations

import statistics
from collections import defaultdict

from dft.core.timeutil import from_unix
from dft.modules.network_forensics.pcap import SUSPICIOUS_PORTS, WELL_KNOWN, analyze_capture
from dft.modules.threat_intelligence.ioc import classify_ip, domain_is_suspicious
from dft.plugins.base import Dependency, ForensicModule, Option


def _iso(ts):
    return from_unix(ts, "us").iso() if ts else None


def detect_beacons(convs, min_conns=5, max_cv=0.15):
    groups = defaultdict(list)
    for c in convs:
        if c.proto in ("TCP", "UDP") and classify_ip(c.b) not in ("private", "loopback", "multicast") or c.proto == "TCP":
            groups[(c.a, c.b, c.bp, c.proto)].append(c.first)
    out = []
    for (a, b, bp, proto), starts in groups.items():
        if len(starts) < min_conns or bp == 53:
            continue
        starts.sort()
        deltas = [y - x for x, y in zip(starts, starts[1:]) if y - x > 0.5]
        if len(deltas) < min_conns - 1:
            continue
        mean = statistics.mean(deltas)
        cv = statistics.pstdev(deltas) / mean if mean else 1
        if cv <= max_cv and mean >= 5:
            out.append({"client": a, "server": b, "port": bp, "proto": proto, "connections": len(starts),
                        "mean_interval_s": round(mean, 2), "jitter_cv": round(cv, 3)})
    return out


class PcapAnalysis(ForensicModule):
    name = "network.pcap"
    title = "PCAP / PCAPNG analysis"
    category = "network"
    description = ("Offline packet analysis: protocols, conversations, TCP/UDP, DNS, HTTP, TLS (SNI/JA3/JA3S), cleartext credentials, "
                   "statistics and timelines, with detections for beaconing, port scans, DNS tunnelling, suspicious ports and downloads.")
    input_types = ("network_capture", "file")
    output_types = ("findings", "tables", "timeline", "iocs")
    dependencies = (Dependency("dpkt", purpose="packet decoding"),)
    options = (Option("max_packets_table", "int", 100000, "Maximum packets kept in the searchable packet table"),
               Option("timeline_conversations", "bool", True, "Add conversation starts to the timeline"))

    def run(self, ctx):
        r = self.new_result(ctx)
        d = analyze_capture(ctx.target, int(ctx.opt("max_packets_table")), ctx.progress, ctx.cancelled)
        dur = (d["last_ts"] - d["first_ts"]) if d["first_ts"] else 0
        r.summary = {"packets": d["packet_count"], "bytes": d["total_bytes"], "first_packet": _iso(d["first_ts"]),
                     "last_packet": _iso(d["last_ts"]), "duration_s": round(dur, 3), "conversations": len(d["conversations"]),
                     "dns_queries": len(d["dns_queries"]), "http_requests": len(d["http"]), "tls_handshakes": len(d["tls"]),
                     "linktype": d["linktype"]}
        r.add_finding("Capture statistics", f"{d['packet_count']} packets, {d['total_bytes']:,} bytes over {dur:.1f}s", kind="observed", **r.summary)
        for e in d["errors"][:20]:
            r.warnings.append(f"packet {e['packet']}: {e['error']}")
        if d["errors"]:
            r.status = "partial" if d["packet_count"] else "error"
        for p in d["packets"]:
            p["time"] = _iso(p.pop("ts"))
        r.add_table("packets", d["packets"], ["no", "time", "src", "sport", "dst", "dport", "proto", "length", "info"])
        conv_rows = []
        for c in d["conversations"]:
            conv_rows.append({"proto": c.proto, "src": c.a, "sport": c.ap, "dst": c.b, "dport": c.bp, "service": WELL_KNOWN.get(c.bp, ""),
                              "app": ",".join(sorted(c.app)), "packets": c.packets, "bytes_out": c.bytes_ab, "bytes_in": c.bytes_ba,
                              "start": _iso(c.first), "end": _iso(c.last), "duration_s": round(c.last - c.first, 3),
                              "dst_scope": classify_ip(c.b), "syn": c.syn, "synack": c.synack, "rst": c.rst})
        r.add_table("conversations", sorted(conv_rows, key=lambda x: -(x["bytes_out"] + x["bytes_in"])))
        for q in d["dns_queries"]:
            q["time"] = _iso(q.pop("ts"))
        for a in d["dns_answers"]:
            a["time"] = _iso(a.pop("ts"))
        r.add_table("dns_queries", d["dns_queries"], ["time", "client", "server", "qtype", "query", "id"])
        r.add_table("dns_answers", d["dns_answers"], ["time", "query", "type", "answer", "ttl", "server"])
        for h in d["http"]:
            h["time"] = _iso(h.pop("ts"))
        r.add_table("http_requests", d["http"], ["time", "client", "server", "port", "method", "host", "uri", "user_agent", "status",
                                                 "response_type", "response_mz", "response_sha256", "referer"])
        for t in d["tls"]:
            t["time"] = _iso(t.pop("ts"))
        r.add_table("tls", d["tls"], ["time", "client", "server", "port", "sni", "client_version", "server_version", "cipher", "alpn",
                                      "ja3_md5", "ja3s_md5", "ja3"])
        for c in d["credentials"]:
            c["time"] = _iso(c.pop("ts"))
        r.add_table("cleartext_credentials", d["credentials"])
        r.add_table("protocol_distribution", [{"protocol": k, "packets": v} for k, v in d["protocols"].most_common()])
        r.add_table("top_talkers", [{"ip": ip, "bytes_sent": b, "bytes_received": d["received"].get(ip, 0), "scope": classify_ip(ip)}
                                    for ip, b in d["talkers"].most_common(50)])
        r.add_table("top_ports", [{"proto": k[0], "port": k[1], "service": WELL_KNOWN.get(k[1], ""), "packets": v} for k, v in d["ports"].most_common(50)])
        r.add_table("traffic_per_minute", [{"minute": _iso(k), "bytes": v} for k, v in sorted(d["per_minute"].items())])
        # ---------------- detections (interpretations)
        susp = []
        for b in detect_beacons(d["conversations"]):
            susp.append(("high", "Periodic beaconing", f"{b['client']} -> {b['server']}:{b['port']} {b['connections']} connections every "
                         f"~{b['mean_interval_s']}s (jitter CV {b['jitter_cv']})", b))
        for src, targets in d["syn_targets"].items():
            ports = {p for _, p in targets}
            hosts = {h for h, _ in targets}
            if len(ports) >= 15:
                susp.append(("high", "Port scan", f"{src} sent SYNs to {len(ports)} ports on {len(hosts)} host(s)", {"src": src, "ports": len(ports)}))
            elif len(hosts) >= 20:
                susp.append(("medium", "Host sweep", f"{src} sent SYNs to {len(hosts)} hosts", {"src": src, "hosts": len(hosts)}))
        for c in conv_rows:
            if c["dport"] in SUSPICIOUS_PORTS:
                susp.append(("medium", "Suspicious port", f"{c['src']} -> {c['dst']}:{c['dport']} ({WELL_KNOWN.get(c['dport'], 'unusual')})", c))
            if "HTTP" in c["app"].split(",") and c["dport"] not in (80, 8080, 8000, 8008):
                susp.append(("low", "HTTP on non-standard port", f"{c['dst']}:{c['dport']}", c))
            if c["dport"] == 445 and c["dst_scope"] in ("public", "documentation"):
                susp.append(("high", "SMB to the Internet", f"{c['src']} -> {c['dst']}:445", c))
            if c["dst_scope"] in ("public", "documentation") and c["bytes_out"] > 50 * 1024 * 1024 and c["bytes_out"] > 5 * max(c["bytes_in"], 1):
                susp.append(("high", "Large outbound transfer", f"{c['bytes_out']:,} bytes to {c['dst']}:{c['dport']} (possible exfiltration)", c))
        from dft.modules.file_forensics.identify import shannon_entropy
        qcount = defaultdict(int)
        txt = 0
        for q in d["dns_queries"]:
            name = q["query"].lower()
            base = ".".join(name.split(".")[-2:])
            qcount[base] += 1
            txt += q["qtype"] == "TXT"
            lbl = name.split(".")[0]
            if len(name) > 60 or (len(lbl) > 30 and shannon_entropy(lbl.encode()) > 3.8):
                susp.append(("medium", "Possible DNS tunnelling/DGA", f"long or high-entropy query {name}", q))
            for why in domain_is_suspicious(name):
                susp.append(("low", "Suspicious domain", f"{name}: {why}", q))
        for base, cnt in qcount.items():
            if cnt > 200:
                susp.append(("medium", "High query volume to one domain", f"{cnt} queries under {base}", {"domain": base}))
        if txt > 50:
            susp.append(("medium", "Many DNS TXT queries", f"{txt} TXT queries (tunnelling indicator)", {}))
        nx = sum(1 for a in d["dns_answers"] if a["type"] == "NXDOMAIN")
        if nx > 20:
            susp.append(("medium", "Many NXDOMAIN responses", f"{nx} NXDOMAIN answers (DGA indicator)", {}))
        for h in d["http"]:
            if h.get("response_mz") or h["uri"].lower().endswith((".exe", ".dll", ".ps1", ".bat", ".hta", ".scr", ".msi", ".vbs")):
                susp.append(("high", "Executable download over HTTP", f"{h['method']} http://{h['host']}{h['uri']}", h))
            ua = h.get("user_agent", "").lower()
            if not ua or any(k in ua for k in ("curl", "wget", "python", "powershell", "certutil", "bitsadmin", "go-http")):
                susp.append(("low", "Scripted/unusual HTTP client", f"User-Agent '{h.get('user_agent', '')}' to {h['host']}", h))
        for c in d["credentials"]:
            susp.append(("high", "Cleartext credentials", f"{c['protocol']} login for '{c['username']}' {c['client']} -> {c['server']}", c))
        for i in d["icmp_large"][:20]:
            susp.append(("medium", "Large ICMP payload", f"{i['src']} -> {i['dst']} {i['size']} bytes (ICMP tunnelling indicator)", i))
        seen = set()
        for sev, title, desc, data in susp:
            if (title, desc) in seen:
                continue
            seen.add((title, desc))
            r.add_finding(title, desc, sev, "interpretation", **{k: v for k, v in (data or {}).items() if not isinstance(v, set)})
        r.add_table("detections", [{"severity": s, "detection": t, "detail": de} for s, t, de, _ in susp if (t, de) in seen])
        # ---------------- IOCs
        for c in conv_rows:
            for ip in (c["src"], c["dst"]):
                sc = classify_ip(ip)
                if sc in ("public", "documentation"):
                    r.add_ioc("ipv6" if ":" in ip else "ipv4", ip, f"{c['proto']} {c['src']}:{c['sport']} -> {c['dst']}:{c['dport']}")
        for q in d["dns_queries"]:
            if "." in q["query"] and not q["query"].endswith((".local", ".arpa", ".lan", ".internal")):
                r.add_ioc("domain", q["query"].lower().rstrip("."), f"DNS query from {q['client']}")
        for a in d["dns_answers"]:
            if a["type"] in ("A", "AAAA") and classify_ip(a["answer"]) in ("public", "documentation"):
                r.add_ioc("ipv4" if a["type"] == "A" else "ipv6", a["answer"], f"DNS answer for {a['query']}")
        for h in d["http"]:
            r.add_ioc("url", f"http://{h['host']}{h['uri']}", f"HTTP {h['method']} from {h['client']}")
            if h.get("response_sha256"):
                r.add_ioc("sha256", h["response_sha256"], f"HTTP response body from {h['host']}{h['uri']}")
        for t in d["tls"]:
            if t.get("sni"):
                r.add_ioc("domain", t["sni"].lower(), f"TLS SNI from {t['client']}")
            r.add_ioc("ja3", t["ja3_md5"], f"TLS client {t['client']} -> {t['server']}")
        # ---------------- timeline
        src = "network.pcap"
        for q in d["dns_queries"]:
            from dft.core.timeutil import parse_iso
            r.add_event(parse_iso(q["time"]), src, "DNS", "dns_query", f"{q['client']} queried {q['qtype']} {q['query']}", str(ctx.target))
        for h in d["http"]:
            from dft.core.timeutil import parse_iso
            r.add_event(parse_iso(h["time"]), src, "HTTP", "http_request", f"{h['client']} {h['method']} http://{h['host']}{h['uri']}", str(ctx.target))
        for t in d["tls"]:
            from dft.core.timeutil import parse_iso
            r.add_event(parse_iso(t["time"]), src, "TLS", "tls_client_hello", f"{t['client']} -> {t['server']}:{t['port']} SNI={t.get('sni')}", str(ctx.target))
        if ctx.opt("timeline_conversations"):
            for c in d["conversations"][:20000]:
                r.add_event(from_unix(c.first, "us"), src, "conversation", "connection_start",
                            f"{c.proto} {c.a}:{c.ap} -> {c.b}:{c.bp} ({c.packets} pkts)", str(ctx.target))
        for st in (r.events[:1]):
            st.tz_note = "UTC (pcap timestamps are epoch-based)"
        ctx.progress(100, "done")
        return r


MODULES = [PcapAnalysis]
