"""Optional threat-intelligence enrichment (VirusTotal, AbuseIPDB, AlienVault OTX).

Privacy rules enforced here:
* Disabled unless an API key is configured for the provider.
* Only IOC *values* (hashes, IPs, domains, URLs) are ever sent - never files,
  file contents, or case metadata.
* Every call requires an explicit ``approved=True`` from the caller; the GUI
  and CLI obtain it by showing the investigator the exact list of values and
  destinations first (see :func:`plan`). The approval is written to the audit log.
"""
from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request

from dft.database.audit import audit
from dft.modules.threat_intelligence.ioc import classify_ip

PROVIDERS = {
    "virustotal": {"setting": "ti_virustotal_api_key", "types": {"md5", "sha1", "sha256", "ipv4", "ipv6", "domain", "url"},
                   "host": "www.virustotal.com"},
    "abuseipdb": {"setting": "ti_abuseipdb_api_key", "types": {"ipv4", "ipv6"}, "host": "api.abuseipdb.com"},
    "otx": {"setting": "ti_otx_api_key", "types": {"md5", "sha1", "sha256", "ipv4", "ipv6", "domain", "url"}, "host": "otx.alienvault.com"},
}


class ApprovalRequired(PermissionError):
    pass


def configured(settings: dict) -> list[str]:
    return [p for p, d in PROVIDERS.items() if settings.get(d["setting"])]


def plan(iocs: list[dict], providers: list[str]) -> list[dict]:
    """What *would* be sent: [{provider, host, ioc_type, value}] (private/reserved IPs are never sent)."""
    out = []
    for p in providers:
        d = PROVIDERS[p]
        for i in iocs:
            t, v = i["ioc_type"], i["value"]
            if t not in d["types"]:
                continue
            if t in ("ipv4", "ipv6") and classify_ip(v) != "public":
                continue
            out.append({"provider": p, "host": d["host"], "ioc_type": t, "value": v, "ioc_id": i.get("id")})
    return out


def _get(url: str, headers: dict, timeout: int = 20) -> dict:
    req = urllib.request.Request(url, headers={**headers, "Accept": "application/json", "User-Agent": "DFT-enrichment/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"ok": True, "status": resp.status, "data": json.loads(resp.read(4 << 20) or b"{}")}
    except urllib.error.HTTPError as e:
        return {"ok": False, "status": e.code, "error": "not found" if e.code == 404 else f"HTTP {e.code}"}
    except Exception as e:
        return {"ok": False, "status": None, "error": f"{type(e).__name__}: {e}"}


def query(provider: str, ioc_type: str, value: str, key: str) -> dict:
    q = urllib.parse.quote(value, safe="")
    if provider == "virustotal":
        path = {"md5": "files", "sha1": "files", "sha256": "files", "ipv4": "ip_addresses", "ipv6": "ip_addresses",
                "domain": "domains"}.get(ioc_type)
        if ioc_type == "url":
            path, q = "urls", base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        r = _get(f"https://www.virustotal.com/api/v3/{path}/{q}", {"x-apikey": key})
        if r["ok"]:
            a = r["data"].get("data", {}).get("attributes", {})
            st = a.get("last_analysis_stats", {})
            r["summary"] = {"malicious": st.get("malicious"), "suspicious": st.get("suspicious"), "harmless": st.get("harmless"),
                            "reputation": a.get("reputation"), "names": (a.get("names") or [])[:5]}
    elif provider == "abuseipdb":
        r = _get(f"https://api.abuseipdb.com/api/v2/check?ipAddress={q}&maxAgeInDays=90", {"Key": key})
        if r["ok"]:
            d = r["data"].get("data", {})
            r["summary"] = {k: d.get(k) for k in ("abuseConfidenceScore", "countryCode", "isp", "totalReports", "lastReportedAt")}
    else:
        sec = {"md5": "file", "sha1": "file", "sha256": "file", "ipv4": "IPv4", "ipv6": "IPv6", "domain": "domain", "url": "url"}[ioc_type]
        r = _get(f"https://otx.alienvault.com/api/v1/indicators/{sec}/{q}/general", {"X-OTX-API-KEY": key})
        if r["ok"]:
            pi = r["data"].get("pulse_info", {})
            r["summary"] = {"pulse_count": pi.get("count"), "pulses": [p.get("name") for p in pi.get("pulses", [])[:5]]}
    r.pop("data", None)
    return r


def enrich(db, case_id: str, items: list[dict], settings: dict, approved: bool = False, actor: str | None = None,
           delay: float = 0.0, progress=None) -> list[dict]:
    """Run an approved enrichment plan and store results on the iocs rows."""
    if not approved:
        raise ApprovalRequired("enrichment sends IOC values to third parties and requires explicit investigator approval")
    audit(db, "ti.enrichment.approved", {"count": len(items), "destinations": sorted({i["host"] for i in items}),
                                         "values": [f"{i['ioc_type']}:{i['value']}" for i in items][:500]}, case_id, actor=actor)
    out = []
    for n, it in enumerate(items):
        key = settings.get(PROVIDERS[it["provider"]]["setting"])
        res = query(it["provider"], it["ioc_type"], it["value"], key) if key else {"ok": False, "error": "no API key"}
        res.update(provider=it["provider"], ioc_type=it["ioc_type"], value=it["value"], queried=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        out.append(res)
        with db.tx() as c:
            row = c.execute("SELECT id, enrichment FROM iocs WHERE case_id=? AND ioc_type=? AND value=?",
                            (case_id, it["ioc_type"], it["value"])).fetchone()
            if row:
                enr = json.loads(row["enrichment"] or "{}")
                enr[it["provider"]] = {k: res.get(k) for k in ("ok", "status", "error", "summary", "queried")}
                c.execute("UPDATE iocs SET enrichment=? WHERE id=?", (json.dumps(enr), row["id"]))
        if progress:
            progress(int((n + 1) * 100 / max(len(items), 1)), f"{it['provider']} {it['value']}")
        if delay:
            time.sleep(delay)
    audit(db, "ti.enrichment.completed", {"queried": len(out), "ok": sum(1 for o in out if o.get("ok"))}, case_id, actor=actor)
    return out
