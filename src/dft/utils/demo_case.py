"""Builds a fully analysed demonstration case from synthetic sample evidence."""
from __future__ import annotations

from pathlib import Path

DEMO_PLAN = [
    # (sample key, evidence name, evidence type, acquisition_type, modules)
    ("disk/usb_stick.dd", "USB stick image", "removable_media_image", None, ["disk.layout", "disk.filesystem", "disk.unallocated"]),
    ("network/incident.pcap", "Perimeter capture", "network_capture", None, ["network.pcap"]),
    ("malware/invoice_dropper.exe", "Suspicious attachment", "executable", None, ["malware.static", "malware.yara"]),
    ("windows", "Workstation WS-042 triage collection", "directory", "logical (directory collection)", ["windows.triage"]),
    ("linux", "Web server root filesystem", "directory", "logical (directory collection)", ["linux.triage"]),
    ("browser_chrome", "Chrome profile (WS-042)", "browser_db", None, ["browser.analyze"]),
    ("documents/invoice_0420.pdf", "Invoice PDF", "document", None, ["document.analyze"]),
    ("documents/proposal.docx", "Proposal DOCX", "document", None, ["document.analyze"]),
    ("images/IMG_0420.jpg", "Photo IMG_0420", "image", None, ["image.analyze"]),
    ("android", "Android logical extraction", "mobile_backup", "logical (directory collection)", ["mobile.analyze"]),
]


def build(db, samples_dir: Path, investigator: str = "Demo Investigator", progress=None, sandbox: bool | None = None) -> str:
    from dft.analysis.service import AnalysisService
    from dft.core.cases import CaseManager
    from dft.evidence.manager import EvidenceManager
    from dft.utils.sample_data import generate

    samples_dir = Path(samples_dir)
    if not (samples_dir / "manifest.json").exists():
        generate(samples_dir)
    import json
    manifest = json.loads((samples_dir / "manifest.json").read_text())
    cm, em, an = CaseManager(db), EvidenceManager(db), AnalysisService(db)
    case = cm.create("DEMO - Operation Paper Trail", "Synthetic demonstration case: a phishing attachment led to a workstation compromise, "
                     "beaconing to a DGA domain, data staging on a USB stick and a separate Linux web-server intrusion. All evidence is "
                     "fabricated.", investigator, "DFT Demo Lab", priority="high", tags="demo,synthetic")
    cid = case["id"]
    cm.add_note(cid, "Case created automatically from DFT synthetic sample data.", investigator)
    total = sum(len(x[4]) for x in DEMO_PLAN)
    done = 0
    for key, name, etype, acq, modules in DEMO_PLAN:
        path = samples_dir / manifest.get(key, key)
        if not path.exists():
            continue
        ev = em.register(cid, path, name=name, evidence_type=etype, acquisition_type=acq, acquired_by=investigator,
                         acquisition_method="synthetic sample generator", source_timezone="UTC" if key == "disk/usb_stick.dd" else "")
        for m in modules:
            if progress:
                progress(int(done * 100 / total), f"{m} on {name}")
            an.run(cid, m, ev["id"], sandbox=sandbox)
            done += 1
    cm.update(cid, conclusions=("Investigator conclusions (demo): the synthetic evidence is consistent with execution of a macro-enabled "
                                "document and a packed dropper on WS-042, followed by TLS beaconing to a DGA-style domain. These "
                                "conclusions are illustrative only."), status="in_progress")
    return cid
