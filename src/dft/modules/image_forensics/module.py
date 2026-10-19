"""Image forensics modules."""
from __future__ import annotations

import datetime as _dt
from pathlib import Path

from dft.core.hashing import hash_file
from dft.core.timeutil import localize
from dft.modules.file_forensics.identify import identify_file
from dft.modules.image_forensics import analysis as A
from dft.plugins.base import Dependency, ForensicModule, Option

ELA_NOTE = ("Error Level Analysis and the other checks are indicators, not proof of manipulation: recompression, resizing, "
            "high-contrast edges and text also produce strong ELA responses. Corroborate with other evidence.")


def _exif_dt(v, tz, label):
    try:
        d = _dt.datetime.strptime(str(v).strip()[:19], "%Y:%m:%d %H:%M:%S")
    except ValueError:
        return None
    return localize(d, f"EXIF {v}", "s", tz, label)


class ImageAnalyze(ForensicModule):
    name = "image.analyze"
    title = "Image forensics"
    category = "image"
    description = "EXIF/GPS extraction, format verification, perceptual hashes, JPEG quality, ELA, thumbnails and editing indicators."
    input_types = ("image", "file")
    output_types = ("findings", "tables", "timeline", "artifacts")
    dependencies = (Dependency("PIL", package="Pillow"), Dependency("imagehash", required=False),
                    Dependency("exifread", required=False))
    options = (Option("ela_quality", "int", 90, "Re-save quality used for ELA"),
               Option("ela", "bool", True, "Generate an ELA image"))

    def run(self, ctx):
        r = self.new_result(ctx)
        p = ctx.target
        img, data = A._open(p)
        ident = identify_file(p)
        fmt = img.format
        hashes = hash_file(p, ("md5", "sha256"))
        info = {"format": fmt, "mode": img.mode, "width": img.width, "height": img.height, "signature_type": ident["type"],
                "extension_mismatch": ident["extension_mismatch"], **hashes}
        q = A.jpeg_quality(img) if fmt == "JPEG" else None
        if q:
            info["estimated_jpeg_quality"] = q
        ph = A.perceptual_hashes(img)
        info.update(ph)
        exif = A.exif_data(img)
        gps_raw = exif.pop("_gps_raw", None)
        er = A.exifread_tags(data)
        r.summary = {k: info[k] for k in ("format", "width", "height") if k in info}
        r.add_finding("Image properties", f"{fmt} {img.width}x{img.height} {img.mode}", kind="observed", **info)
        r.add_table("properties", [{"field": k, "value": v} for k, v in info.items()], ["field", "value"])
        r.add_table("exif", [{"tag": k, "value": str(v)[:500]} for k, v in sorted(exif.items())], ["tag", "value"])
        if er:
            r.add_table("exif_detailed", [{"tag": k, "value": v} for k, v in sorted(er.items())], ["tag", "value"])
        if ident["extension_mismatch"]:
            r.add_finding("Format/extension mismatch", f"content is {ident['type']} but extension is .{ident['extension']}", "medium", "interpretation")
        if fmt and ident.get("mime") and fmt.lower() not in ident["mime"] and not (fmt == "MPO" and "jpeg" in ident["mime"]):
            r.add_finding("Decoder/signature disagreement", f"Pillow decoded {fmt} but signature says {ident['type']}", "low", "interpretation")
        if gps_raw:
            dec = A.gps_decimal(gps_raw)
            if dec:
                r.summary["gps"] = dec
                r.add_finding("GPS coordinates", f"{dec[0]}, {dec[1]}", "medium", "extracted", latitude=dec[0], longitude=dec[1],
                              map_url=f"https://www.openstreetmap.org/?mlat={dec[0]}&mlon={dec[1]}#map=16/{dec[0]}/{dec[1]}",
                              note="map link is not opened automatically")
        for k in ("Make", "Model", "Software", "Artist", "Copyright", "HostComputer", "BodySerialNumber", "LensModel", "ImageUniqueID"):
            if exif.get(k):
                r.add_finding(f"EXIF {k}", str(exif[k]), kind="extracted")
        tz = ctx.source_tz
        dts = {}
        for k in ("DateTimeOriginal", "DateTimeDigitized", "DateTime"):
            if exif.get(k):
                st = _exif_dt(exif[k], tz, ctx.evidence.get("source_timezone"))
                if st:
                    dts[k] = st
                    r.add_event(st, "image", "EXIF", {"DateTimeOriginal": "photo_taken", "DateTimeDigitized": "photo_digitized",
                                                      "DateTime": "image_modified"}[k], f"{p.name}: EXIF {k}", str(p))
        # ------------------------------------------------ indicators
        sw = str(exif.get("Software", "")).lower()
        if any(e in sw for e in A.EDITORS):
            r.add_finding("Editing software recorded", f"EXIF Software = {exif['Software']}", "medium", "interpretation")
        if "DateTimeOriginal" in dts and "DateTime" in dts and dts["DateTime"].utc and dts["DateTimeOriginal"].utc and \
                dts["DateTime"].utc > dts["DateTimeOriginal"].utc + _dt.timedelta(seconds=60):
            r.add_finding("Modified after capture", f"DateTime {exif['DateTime']} is later than DateTimeOriginal {exif['DateTimeOriginal']}",
                          "low", "interpretation")
        if fmt == "JPEG" and not exif:
            r.add_finding("No EXIF metadata", "JPEG without EXIF: stripped by software, messaging app or deliberately", "low", "interpretation")
        if exif.get("Make") and not exif.get("DateTimeOriginal"):
            r.add_finding("Incomplete camera metadata", "camera Make present but DateTimeOriginal missing", "low", "interpretation")
        if q and q < 75:
            r.add_finding("Low JPEG quality", f"estimated quality {q} (recompressed/shared image)", "info", "interpretation")
        th = A.embedded_thumbnail(data)
        if th is not None and ph:
            try:
                import imagehash
                tph = str(imagehash.phash(th.convert("RGB")))
                dist = A.hamming(tph, ph["phash"])
                r.add_finding("EXIF thumbnail comparison", f"pHash distance between embedded thumbnail and image: {dist}",
                              "medium" if dist > 12 else "info", "interpretation" if dist > 12 else "observed", distance=dist,
                              note="large distance means the thumbnail shows different content (image edited without updating thumbnail)")
            except Exception:
                pass
        out = ctx.out_dir("image")
        tpath = A.thumbnail(img, out / f"{p.stem}_thumb.png")
        r.artifacts.append({"path": tpath, "description": f"thumbnail of {p.name}"})
        if ctx.opt("ela"):
            e = A.ela(img, out / f"{p.stem}_ela_q{ctx.opt('ela_quality')}.png", int(ctx.opt("ela_quality")))
            r.artifacts.append({"path": e["ela_image"], "description": f"ELA of {p.name} at quality {e['quality']}"})
            r.add_table("ela", [{"field": k, "value": v} for k, v in e.items()], ["field", "value"])
            r.summary["ela_image"] = e["ela_image"]
            r.add_finding("Error Level Analysis", f"ELA generated (max error {e['max_error']}, hot-block ratio {e['hot_block_ratio']}). {ELA_NOTE}",
                          "low" if e["hot_block_ratio"] > 0.05 else "info", "interpretation", **e)
        r.summary["thumbnail"] = tpath
        return r


class ImageCompare(ForensicModule):
    name = "image.compare"
    title = "Image comparison / duplicate detection"
    category = "image"
    description = "Exact (SHA-256) and near-duplicate (perceptual hash) detection across a directory, or comparison of two images incl. metadata diff."
    input_types = ("directory", "image", "file")
    output_types = ("findings", "tables")
    dependencies = (Dependency("PIL", package="Pillow"), Dependency("imagehash"))
    options = (Option("other", "path", "", "Second image (when the target is a single image)"),
               Option("threshold", "int", 8, "Maximum pHash Hamming distance for near-duplicates"))

    def run(self, ctx):
        r = self.new_result(ctx)
        thr = int(ctx.opt("threshold"))
        if ctx.target.is_file():
            other = Path(str(ctx.opt("other") or ""))
            if not other.is_file():
                r.status = "error"
                r.errors.append("option 'other' must name a second image when the target is a file")
                return r
            a, da = A._open(ctx.target)
            b, db = A._open(other)
            ha, hb = A.perceptual_hashes(a), A.perceptual_hashes(b)
            dist = {k: A.hamming(ha[k], hb[k]) for k in ha}
            ea, eb = A.exif_data(a), A.exif_data(b)
            ea.pop("_gps_raw", None)
            eb.pop("_gps_raw", None)
            diff = [{"tag": k, "a": str(ea.get(k, ""))[:200], "b": str(eb.get(k, ""))[:200]} for k in sorted(set(ea) | set(eb))
                    if str(ea.get(k)) != str(eb.get(k))]
            r.add_table("metadata_differences", diff)
            r.add_table("hash_distances", [{"hash": k, "a": ha[k], "b": hb[k], "distance": v} for k, v in dist.items()])
            same = hash_file(ctx.target, ("sha256",)) == hash_file(other, ("sha256",))
            r.summary = {"identical_bytes": same, "phash_distance": dist["phash"], "size_a": a.size, "size_b": b.size,
                         "metadata_differences": len(diff)}
            verdict = "byte-identical" if same else "visually near-identical" if dist["phash"] <= thr else "visually different"
            r.add_finding("Image comparison", f"{verdict} (pHash distance {dist['phash']}, {len(diff)} metadata differences)", kind="observed", **r.summary)
            return r
        files = [p for p in sorted(ctx.target.rglob("*")) if p.is_file() and p.suffix.lower() in A.IMAGE_EXT]
        recs = []
        for i, p in enumerate(files):
            ctx.check_cancel()
            ctx.progress(i * 90 // max(len(files), 1), f"hashing {p.name}")
            try:
                img, _ = A._open(p)
                recs.append({"path": str(p.relative_to(ctx.target)), "sha256": hash_file(p, ("sha256",))["sha256"],
                             "width": img.width, "height": img.height, **A.perceptual_hashes(img)})
            except Exception as exc:
                r.warnings.append(f"{p}: {exc}")
        r.add_table("images", recs)
        exact, near = {}, []
        for x in recs:
            exact.setdefault(x["sha256"], []).append(x["path"])
        for i in range(len(recs)):
            for j in range(i + 1, len(recs)):
                if recs[i]["sha256"] == recs[j]["sha256"]:
                    continue
                d = A.hamming(recs[i]["phash"], recs[j]["phash"])
                if d <= thr:
                    near.append({"a": recs[i]["path"], "b": recs[j]["path"], "phash_distance": d})
        r.add_table("exact_duplicates", [{"sha256": h, "count": len(v), "paths": " | ".join(v)} for h, v in exact.items() if len(v) > 1])
        r.add_table("near_duplicates", near)
        r.summary = {"images": len(recs), "exact_duplicate_groups": sum(1 for v in exact.values() if len(v) > 1), "near_duplicate_pairs": len(near)}
        r.add_finding("Duplicate analysis", f"{r.summary['exact_duplicate_groups']} exact groups, {len(near)} near-duplicate pairs", kind="observed", **r.summary)
        return r


MODULES = [ImageAnalyze, ImageCompare]
