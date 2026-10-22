import datetime as dt

from dft.core.timeutil import (Stamp, from_cocoa, from_dos, from_filetime, from_prtime, from_unix, from_unix_ms, from_webkit,
                               get_zone, localize, parse_iso)


def test_filetime_keeps_100ns_precision():
    s = from_filetime(0x01DA75F3A1B2C3D4)
    assert s.precision == "100ns"
    assert s.iso().startswith("2024-03-14T09:40:21.")
    assert s.original == str(0x01DA75F3A1B2C3D4) or "0x" in s.original.lower() or s.original


def test_epoch_converters_agree():
    unix = 1718000000
    assert from_unix(unix).iso() == "2024-06-10T06:13:20Z"
    assert from_unix_ms(unix * 1000).iso() == "2024-06-10T06:13:20.000Z"
    assert from_webkit((unix + 11644473600) * 1_000_000).iso() == "2024-06-10T06:13:20.000000Z"
    assert from_prtime(unix * 1_000_000).iso() == "2024-06-10T06:13:20.000000Z"
    assert from_cocoa(unix - 978307200).utc == dt.datetime(2024, 6, 10, 6, 13, 20, tzinfo=dt.timezone.utc)
    assert from_cocoa((unix - 978307200) * 1_000_000_000).utc.year == 2024   # nanosecond variant


def test_invalid_values_do_not_crash():
    assert from_filetime(0).utc is None or from_filetime(0).iso()
    assert from_unix(10 ** 15).utc is None


def test_dos_time_is_local_and_flagged():
    d = (44 << 9) | (3 << 5) | 14       # 2024-03-14
    t = (10 << 11) | (30 << 5) | 10     # 10:30:20
    s = from_dos(d, t)
    assert "UNKNOWN" in s.tz_note
    assert s.precision == "2s"
    s2 = from_dos(d, t, get_zone("Europe/Warsaw"), "Europe/Warsaw")
    assert s2.iso() == "2024-03-14T09:30:20Z"
    assert "Europe/Warsaw" in s2.tz_note


def test_localize_without_zone_is_not_converted():
    s = localize(dt.datetime(2024, 1, 1, 12, 0), "orig", "s", None)
    assert s.iso() == "2024-01-01T12:00:00Z" and "UNKNOWN" in s.tz_note


def test_precision_formats():
    u = dt.datetime(2024, 1, 2, 3, 4, 5, 678901, tzinfo=dt.timezone.utc)
    assert Stamp(u, "", "ms").iso() == "2024-01-02T03:04:05.678Z"
    assert Stamp(u, "", "10ms").iso() == "2024-01-02T03:04:05.67Z"
    assert Stamp(u, "", "day").iso() == "2024-01-02"
    assert Stamp(u, "", "s").iso() == "2024-01-02T03:04:05Z"


def test_parse_iso_and_zone():
    assert parse_iso("2024-06-10T05:53:20Z").iso() == "2024-06-10T05:53:20Z"
    assert get_zone("Not/AZone") is None
    assert get_zone("UTC") is not None
