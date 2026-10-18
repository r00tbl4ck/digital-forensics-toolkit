"""Timestamp conversion with explicit precision and timezone provenance.

Every converter returns a :class:`Stamp` carrying the normalized UTC value
(when it can honestly be derived), the original raw representation, the
native precision of the source format and a note describing any timezone
assumption. Nothing is silently rounded or re-zoned.
"""
from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass

UTC = _dt.timezone.utc
EPOCH_1601 = _dt.datetime(1601, 1, 1, tzinfo=UTC)
EPOCH_1970 = _dt.datetime(1970, 1, 1, tzinfo=UTC)
EPOCH_2001 = _dt.datetime(2001, 1, 1, tzinfo=UTC)


@dataclass
class Stamp:
    utc: _dt.datetime | None          # aware UTC datetime, or None when unknown/invalid
    original: str                      # raw value as found in the source
    precision: str = "s"               # 100ns, us, ms, s, 2s, day
    tz_note: str = "UTC (native to format)"

    def iso(self) -> str | None:
        if self.utc is None:
            return None
        if self.precision in ("100ns", "us"):
            return self.utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        if self.precision == "10ms":
            return self.utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{self.utc.microsecond // 10000:02d}Z"
        if self.precision == "ms":
            return self.utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{self.utc.microsecond // 1000:03d}Z"
        if self.precision == "day":
            return self.utc.strftime("%Y-%m-%d")
        return self.utc.strftime("%Y-%m-%dT%H:%M:%SZ")

    def as_dict(self) -> dict:
        return {"ts_utc": self.iso(), "ts_original": self.original,
                "ts_precision": self.precision, "tz_note": self.tz_note}


def now_utc() -> _dt.datetime:
    return _dt.datetime.now(UTC)


def now_iso() -> str:
    return now_utc().strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _safe_add(base, **kw):
    try:
        return base + _dt.timedelta(**kw)
    except (OverflowError, ValueError):
        return None


def from_filetime(v: int) -> Stamp:
    if not v or v <= 0 or v >= 0x7FFFFFFFFFFFFFFF:
        return Stamp(None, str(v), "100ns")
    return Stamp(_safe_add(EPOCH_1601, microseconds=v // 10), f"FILETIME {v}", "100ns")


def from_webkit(v: int) -> Stamp:
    if not v or v <= 0:
        return Stamp(None, str(v), "us")
    return Stamp(_safe_add(EPOCH_1601, microseconds=int(v)), f"WebKit {v}", "us")


def from_prtime(v: int) -> Stamp:
    if not v or v <= 0:
        return Stamp(None, str(v), "us")
    return Stamp(_safe_add(EPOCH_1970, microseconds=int(v)), f"PRTime {v}", "us")


def from_unix(v: float | int, precision: str = "s") -> Stamp:
    if v is None:
        return Stamp(None, "None", precision)
    try:
        v = float(v)
    except (TypeError, ValueError):
        return Stamp(None, str(v), precision)
    if v <= 0:
        return Stamp(None, str(v), precision)
    return Stamp(_safe_add(EPOCH_1970, seconds=v), f"Unix {v:g}", precision)


def from_unix_ms(v: int) -> Stamp:
    if not v or v <= 0:
        return Stamp(None, str(v), "ms")
    return Stamp(_safe_add(EPOCH_1970, milliseconds=int(v)), f"Unix ms {v}", "ms")


def from_cocoa(v: float | int) -> Stamp:
    """Apple Cocoa/Mac absolute time; auto-detects seconds vs nanoseconds."""
    if v is None or v == 0:
        return Stamp(None, str(v), "s")
    v = float(v)
    if abs(v) > 1e12:
        return Stamp(_safe_add(EPOCH_2001, microseconds=v / 1000), f"Cocoa ns {int(v)}", "us")
    return Stamp(_safe_add(EPOCH_2001, seconds=v), f"Cocoa {v:g}", "s")


def from_dos(date: int, time: int, tz: _dt.tzinfo | None = None, tz_label: str | None = None) -> Stamp:
    """FAT/DOS timestamps are local time with 2-second precision."""
    try:
        d = _dt.datetime(1980 + (date >> 9), (date >> 5) & 0xF, date & 0x1F,
                         time >> 11, (time >> 5) & 0x3F, (time & 0x1F) * 2)
    except ValueError:
        return Stamp(None, f"DOS {date:#06x} {time:#06x}", "2s")
    return localize(d, f"DOS {date:#06x} {time:#06x}", "2s", tz, tz_label)


def localize(naive: _dt.datetime, original: str, precision: str, tz: _dt.tzinfo | None,
             tz_label: str | None = None) -> Stamp:
    """Interpret a naive local timestamp.

    With an investigator-specified zone the value is converted and the note
    says so. Without one, the wall-clock value is kept *as recorded* and the
    note flags that the offset is unknown.
    """
    if tz is not None:
        aware = naive.replace(tzinfo=tz).astimezone(UTC)
        return Stamp(aware, original, precision, f"source local time converted from {tz_label or tz} (investigator-specified)")
    return Stamp(naive.replace(tzinfo=UTC), original, precision, "source local time, offset UNKNOWN - shown as recorded, not converted")


def parse_iso(s: str) -> Stamp:
    try:
        d = _dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return Stamp(None, s)
    prec = "us" if d.microsecond else "s"
    if d.tzinfo is None:
        return Stamp(d.replace(tzinfo=UTC), s, prec, "no offset in source - shown as recorded")
    return Stamp(d.astimezone(UTC), s, prec, "converted from offset in source")


def get_zone(name: str | None):
    if not name:
        return None
    if name.upper() == "UTC":
        return UTC
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    except Exception:
        return None
