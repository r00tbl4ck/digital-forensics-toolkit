"""Image forensics primitives: EXIF/GPS, perceptual hashes, ELA, JPEG quality, thumbnails."""
from __future__ import annotations

import io
from pathlib import Path

from dft.core.safety import open_readonly

EDITORS = ("photoshop", "gimp", "lightroom", "affinity", "paint.net", "pixelmator", "snapseed", "picsart", "facetune",
           "canva", "photopea", "luminar", "capture one", "acdsee", "corel", "fotor", "darktable", "inkscape")
IMAGE_EXT = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".heic", ".jfif"}


def _open(path):
    from PIL import Image
    Image.MAX_IMAGE_PIXELS = 300_000_000  # decompression-bomb guard
    with open_readonly(path) as fh:
        data = fh.read()
    img = Image.open(io.BytesIO(data))
    img.load()
    return img, data


def _ratio(v):
    try:
        return float(v)
    except (TypeError, ValueError, ZeroDivisionError):
        try:
            return v[0] / v[1]
        except Exception:
            return None


def gps_decimal(gps: dict) -> tuple[float, float] | None:
    try:
        def conv(vals, ref):
            d, m, s = (_ratio(x) for x in vals)
            v = d + m / 60 + s / 3600
            return -v if ref in ("S", "W") else v
        lat = conv(gps[2], gps.get(1, "N"))
        lon = conv(gps[4], gps.get(3, "E"))
        return round(lat, 6), round(lon, 6)
    except Exception:
        return None


def exif_data(img) -> dict:
    from PIL import ExifTags
    out = {}
    ex = img.getexif()
    for k, v in ex.items():
        out[ExifTags.TAGS.get(k, f"tag_{k}")] = v
    for ifd_id, name in ((0x8769, "Exif"), (0x8825, "GPS"), (0xA005, "Interop")):
        try:
            ifd = ex.get_ifd(ifd_id)
        except Exception:
            continue
        if not ifd:
            continue
        if name == "GPS":
            out["_gps_raw"] = dict(ifd)
            for k, v in ifd.items():
                out[f"GPS{ExifTags.GPSTAGS.get(k, k)}"] = v
        else:
            for k, v in ifd.items():
                out[ExifTags.TAGS.get(k, f"{name}_{k}")] = v
    clean = {}
    for k, v in out.items():
        if isinstance(v, bytes):
            v = v[:64].hex() + ("..." if len(v) > 64 else "")
        elif isinstance(v, tuple):
            v = [float(x) if hasattr(x, "numerator") else x for x in v]
        elif hasattr(v, "numerator"):
            v = float(v)
        clean[k] = v
    return clean


def exifread_tags(data: bytes) -> dict:
    try:
        import exifread
        tags = exifread.process_file(io.BytesIO(data), details=False)
        return {k: str(v)[:300] for k, v in tags.items() if k != "JPEGThumbnail"}
    except Exception:
        return {}


def jpeg_quality(img) -> int | None:
    """Estimate libjpeg quality from the luminance quantization table."""
    q = getattr(img, "quantization", None)
    if not q or 0 not in q:
        return None
    std = [16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56, 14, 17, 22, 29, 51, 87, 80, 62,
           18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99]
    table = list(q[0])
    # Pillow returns zigzag-ordered tables; compare totals which is order-independent
    scale = sum(table) * 100 / sum(std)
    quality = (200 - scale) / 2 if scale <= 100 else 5000 / scale
    return max(1, min(100, round(quality)))


def perceptual_hashes(img) -> dict:
    try:
        import imagehash
    except ImportError:
        return {}
    im = img.convert("RGB")
    return {"phash": str(imagehash.phash(im)), "dhash": str(imagehash.dhash(im)), "ahash": str(imagehash.average_hash(im)),
            "whash": str(imagehash.whash(im))}


def hamming(a: str, b: str) -> int:
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def ela(img, out_path: Path, quality: int = 90, scale: int | None = None) -> dict:
    """Error Level Analysis: re-save at a known quality and amplify the difference.

    ELA highlights regions with different compression histories. It is an
    *indicator* only: edges, text, saturated colours and resaving all produce
    bright areas in unmodified images.
    """
    from PIL import Image, ImageChops
    rgb = img.convert("RGB")
    buf = io.BytesIO()
    rgb.save(buf, "JPEG", quality=quality)
    buf.seek(0)
    resaved = Image.open(buf)
    diff = ImageChops.difference(rgb, resaved)
    extrema = diff.getextrema()
    max_diff = max(e[1] for e in extrema) or 1
    factor = scale or max(1, 255 // max_diff)
    out = diff.point(lambda x: min(255, x * factor))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out.save(out_path, "PNG")
    # crude block statistic: share of 16x16 blocks whose mean error is > 2x the image mean
    gray = diff.convert("L")
    w, h = gray.size
    px = gray.load()
    blocks = []
    for by in range(0, h - 15, 16):
        for bx in range(0, w - 15, 16):
            s = sum(px[bx + i, by + j] for i in range(0, 16, 2) for j in range(0, 16, 2))
            blocks.append(s / 64)
    mean = sum(blocks) / len(blocks) if blocks else 0
    hot = sum(1 for b in blocks if mean and b > 2.5 * mean) / len(blocks) if blocks else 0
    return {"ela_image": str(out_path), "quality": quality, "max_error": max_diff, "amplification": factor,
            "mean_block_error": round(mean, 3), "hot_block_ratio": round(hot, 4)}


def thumbnail(img, out_path: Path, size=(256, 256)) -> str:
    t = img.convert("RGB").copy()
    t.thumbnail(size)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    t.save(out_path, "PNG")
    return str(out_path)


def embedded_thumbnail(data: bytes):
    """Return the EXIF-embedded JPEG thumbnail as a PIL image, if present."""
    try:
        import exifread
        tags = exifread.process_file(io.BytesIO(data), details=True)
        th = tags.get("JPEGThumbnail")
        if th:
            from PIL import Image
            return Image.open(io.BytesIO(th))
    except Exception:
        pass
    return None
