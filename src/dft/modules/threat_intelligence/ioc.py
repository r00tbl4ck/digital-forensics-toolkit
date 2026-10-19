"""Indicator-of-compromise extraction with validation and false-positive control."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

# A compact list of TLDs used to validate candidate domains (keeps "file.exe"-style
# false positives out). Extend via extra_tlds.
TLDS = set("""com net org edu gov mil int info biz io co me tv cc ru cn de uk fr jp br it nl es pl in au ca ch se no fi dk
be at cz sk hu ro bg gr pt ie tr ua by kz ir il sa ae eg za ng ke mx ar cl pe ve kr tw hk sg my th vn id ph pk bd lk np
xyz top online site club live app dev cloud space tech store shop pro mobi name asia tk ml ga cf gq pw su ws vip icu
cyou buzz work rest fun win bid loan date download stream link click host press zone email systems network services
lol onion bit eu us lt lv ee is li lu mt cy si hr rs ba me mk al md ge am az uz kg tj tm mn af iq sy jo lb kw qa om
bh ye ma dz tn ly sd et gh ci sn cm ug tz zw zm mw mz ao na bw nz fj""".split())
SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "pw", "top", "xyz", "icu", "cyou", "buzz", "onion", "bit", "su", "zip", "mov"}

RE_IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.|\[\.\])){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
RE_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{1,4}){0,6}(?![0-9A-Fa-f:])")
RE_URL = re.compile(r"\b(?:hxxps?|https?|ftp|sftp|wss?)(?:://|\[://\])[^\s\"'<>`{}|\\^\x00-\x1f]{3,2000}", re.I)
RE_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.|\[\.\]))+([a-z]{2,24})\b", re.I)
RE_EMAIL = re.compile(r"\b[a-z0-9._%+-]{1,64}@(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}\b", re.I)
RE_MD5 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
RE_SHA1 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")
RE_SHA256 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
RE_REGKEY = re.compile(r"\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS)"
                       r"(?:\\[^\\\s\"'<>|*?]{1,255}){1,30}", re.I)
RE_WINPATH = re.compile(r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n\x00]{1,255}\\)*[^\\/:*?\"<>|\r\n\x00]{1,255}\.(?:exe|dll|scr|bat|cmd|ps1|vbs|js|jse|hta|lnk|pif|com|sys|msi)\b", re.I)
RE_BTC = re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

SUSPICIOUS_NAMES = re.compile(
    r"(?i)\b(?:mimikatz|procdump|psexec|lazagne|rubeus|sharphound|bloodhound|cobaltstrike|beacon|meterpreter|"
    r"ncat|netcat|nc\.exe|plink|rclone|anydesk|ngrok|chisel|frp[cs]?|xmrig|wannacry|emotet|trickbot|qakbot|"
    r"invoke-mimikatz|powersploit|empire|sliver|havoc|brute ratel|cain|pwdump|gsecdump|wce\.exe)\b")

_FP_DOMAINS = {"schemas.microsoft.com", "www.w3.org", "schemas.openxmlformats.org", "purl.org", "ns.adobe.com",
               "xml.org", "www.apple.com", "apple.com", "example.com", "localhost"}


_SECTION_WORDS = {"data", "rel", "text", "rodata", "bss", "init", "fini", "got", "plt", "eh_frame", "note", "debug", "dynsym",
                  "dynstr", "gnu", "interp", "tbss", "tdata", "ctors", "dtors", "jcr", "idata", "rdata", "pdata", "reloc", "rsrc"}


def refang(s: str) -> str:
    return (s.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("hxxp", "http")
            .replace("[://]", "://").replace("[@]", "@"))


def defang(v: str) -> str:
    return v.replace("http", "hxxp").replace(".", "[.]")


_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def classify_ip(ip: str) -> str:
    """public | private | loopback | multicast | reserved | documentation | invalid.

    Documentation ranges (RFC 5737/3849) are reported separately: they never
    appear legitimately on real networks, so they are kept as indicators.
    """
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if any(a in n for n in _DOC_NETS if n.version == a.version):
        return "documentation"
    if a.is_loopback:
        return "loopback"
    if a.is_private:
        return "private"
    if a.is_multicast:
        return "multicast"
    if a.is_reserved or a.is_unspecified or a.is_link_local:
        return "reserved"
    return "public"


def _valid_domain(d: str, extra_tlds=()) -> bool:
    d = d.lower().strip(".")
    if d in _FP_DOMAINS or len(d) > 253 or "." not in d:
        return False
    tld = d.rsplit(".", 1)[1]
    if tld not in TLDS and tld not in extra_tlds:
        return False
    labels = d.split(".")
    if any(not lb or len(lb) > 63 for lb in labels):
        return False
    if labels[0] in _SECTION_WORDS:
        return False
    # filenames such as "report.pdf" or "kernel32.dll" are not domains
    if tld in ("py", "exe", "dll", "js", "pdf", "doc", "txt", "zip", "png", "jpg", "sys", "ps1", "bat", "so", "rs"):
        return False
    return True


def extract_iocs(text: str, include_private: bool = True, extra_tlds=(), limit: int = 100000) -> list[dict]:
    """Return de-duplicated IOC dicts: {type, value, refanged_from?}."""
    if not text:
        return []
    seen: set[tuple[str, str]] = set()
    out: list[dict] = []

    def add(t, v, **kw):
        key = (t, v.lower() if t not in ("btc",) else v)
        if key in seen or len(out) >= limit:
            return
        seen.add(key)
        out.append({"type": t, "value": v, **kw})

    for m in RE_URL.finditer(text):
        raw = m.group(0).rstrip(".,;:)]}'\"")
        url = refang(raw)
        try:
            host = urlparse(url).hostname or ""
        except ValueError:
            continue
        if not host:
            continue
        add("url", url, **({"defanged": raw} if raw != url else {}))
        if RE_IPV4.fullmatch(host):
            continue
        if _valid_domain(host, extra_tlds):
            add("domain", host.lower())
    for m in RE_EMAIL.finditer(text):
        v = m.group(0)
        dom = v.split("@", 1)[1]
        if _valid_domain(dom, extra_tlds):
            add("email", v.lower())
    for m in RE_IPV4.finditer(text):
        ip = refang(m.group(0))
        cls = classify_ip(ip)
        if cls == "invalid" or (not include_private and cls not in ("public", "documentation")):
            continue
        if ip.startswith("0.") or ip.endswith(".0.0"):
            continue
        add("ipv4", ip, scope=cls)
    for m in RE_IPV6.finditer(text):
        v = m.group(0)
        if v.count(":") < 2 or "::::" in v:
            continue
        try:
            a = ipaddress.IPv6Address(v)
        except ValueError:
            continue
        cls = classify_ip(str(a))
        if not include_private and cls not in ("public", "documentation"):
            continue
        add("ipv6", str(a), scope=cls)
    for m in RE_DOMAIN.finditer(text):
        d = refang(m.group(0)).lower()
        if "@" in text[max(0, m.start() - 1):m.start()]:
            continue
        if _valid_domain(d, extra_tlds):
            add("domain", d)
    for rx, t in ((RE_SHA256, "sha256"), (RE_SHA1, "sha1"), (RE_MD5, "md5")):
        for m in rx.finditer(text):
            v = m.group(0).lower()
            if len(set(v)) < 6:  # 000000.../ffff... runs are not hashes
                continue
            add(t, v)
    for m in RE_REGKEY.finditer(text):
        add("registry", m.group(0).rstrip("\\ ."))
    for m in RE_WINPATH.finditer(text):
        add("filepath", m.group(0))
    for m in RE_CVE.finditer(text):
        add("cve", m.group(0).upper())
    for m in SUSPICIOUS_NAMES.finditer(text):
        add("suspicious_name", m.group(0).lower())
    return out


def domain_is_suspicious(d: str) -> list[str]:
    from dft.modules.file_forensics.identify import shannon_entropy
    reasons = []
    d = d.lower()
    tld = d.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        reasons.append(f"TLD .{tld} frequently abused")
    label = d.split(".")[0]
    if len(label) >= 16 and shannon_entropy(label.encode()) > 3.6:
        reasons.append("high-entropy label (possible DGA)")
    if d.count(".") >= 5:
        reasons.append("deeply nested subdomains")
    if "xn--" in d:
        reasons.append("punycode (possible homograph)")
    if any(k in d for k in ("ngrok", "duckdns", "no-ip", "ddns", "pastebin", "transfer.sh", "trycloudflare", "serveo")):
        reasons.append("dynamic DNS / tunneling / paste service")
    return reasons
