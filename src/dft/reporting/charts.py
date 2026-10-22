"""Dependency-free SVG charts for HTML reports and the GUI export."""
from __future__ import annotations

from html import escape

SEV_COLORS = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb", "info": "#64748b"}
PALETTE = ["#2563eb", "#16a34a", "#ea580c", "#9333ea", "#0891b2", "#ca8a04", "#db2777", "#475569"]


def bar_chart(items: list[tuple[str, float]], title: str = "", width: int = 640, bar_h: int = 22, colors: dict | None = None) -> str:
    if not items:
        return ""
    mx = max(v for _, v in items) or 1
    label_w = min(260, max(60, max(len(str(k)) for k, _ in items) * 7))
    h = 30 + len(items) * (bar_h + 6)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{h}" role="img" aria-label="{escape(title)}" '
           f'font-family="sans-serif" font-size="12">', f'<text x="0" y="16" font-weight="bold">{escape(title)}</text>']
    for i, (k, v) in enumerate(items):
        y = 26 + i * (bar_h + 6)
        w = (width - label_w - 70) * v / mx
        c = (colors or {}).get(k, PALETTE[i % len(PALETTE)])
        out.append(f'<text x="{label_w - 6}" y="{y + bar_h - 7}" text-anchor="end">{escape(str(k)[:38])}</text>')
        out.append(f'<rect x="{label_w}" y="{y}" width="{max(w, 1):.1f}" height="{bar_h}" fill="{c}" rx="3"/>')
        out.append(f'<text x="{label_w + w + 6:.1f}" y="{y + bar_h - 7}">{v:g}</text>')
    out.append("</svg>")
    return "".join(out)


def histogram(buckets: list[dict], title: str = "", width: int = 760, height: int = 200) -> str:
    if not buckets:
        return ""
    mx = max(b["total"] for b in buckets) or 1
    n = len(buckets)
    pw = width - 50
    bw = max(pw / n, 1)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height + 40}" role="img" aria-label="{escape(title)}" '
           f'font-family="sans-serif" font-size="11">', f'<text x="0" y="14" font-weight="bold">{escape(title)}</text>',
           f'<line x1="40" y1="{height + 20}" x2="{width}" y2="{height + 20}" stroke="#94a3b8"/>',
           f'<text x="36" y="28" text-anchor="end">{mx}</text>']
    for i, b in enumerate(buckets):
        h = (height - 10) * b["total"] / mx
        x = 42 + i * bw
        out.append(f'<rect x="{x:.1f}" y="{height + 20 - h:.1f}" width="{max(bw - 1, 0.8):.1f}" height="{h:.1f}" fill="#2563eb">'
                   f'<title>{escape(b["bucket"])}: {b["total"]}</title></rect>')
    out.append(f'<text x="42" y="{height + 36}">{escape(buckets[0]["bucket"])}</text>')
    out.append(f'<text x="{width}" y="{height + 36}" text-anchor="end">{escape(buckets[-1]["bucket"])}</text>')
    out.append("</svg>")
    return "".join(out)
