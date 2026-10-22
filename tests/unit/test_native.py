import math
import os
from collections import Counter

import pytest

from dft.native import accel

pytestmark = pytest.mark.skipif(not accel.available(), reason="native library not built (scripts/build_native.sh)")


def test_entropy_matches_python():
    data = os.urandom(70000) + b"\x00" * 5000
    c = Counter(data)
    expected = -sum(v / len(data) * math.log2(v / len(data)) for v in c.values())
    assert abs(accel.entropy(data) - expected) < 1e-9


def test_find_all_across_chunk_boundaries(tmp_path):
    pat = b"\xca\xfe\xba\xbe-DFT"
    data = bytearray(os.urandom(9 << 20))
    for off in (0, 77, (4 << 20) - 3, (8 << 20) + 1, len(data) - len(pat)):
        data[off:off + len(pat)] = pat
    p = tmp_path / "big"
    p.write_bytes(data)
    exp, i = [], data.find(pat)
    while i != -1:
        exp.append(i)
        i = data.find(pat, i + 1)
    assert accel.find_all(str(p), pat, 0, 1000) == exp
    assert accel.find_all(str(p), pat, 78, 2) == exp[2:4]


def test_histogram_and_block_entropy(tmp_path):
    p = tmp_path / "h"
    p.write_bytes(b"\x00" * 4096 + os.urandom(4096))
    counts, n = accel.histogram(str(p))
    assert n == 8192 and counts[0] >= 4096
    be = accel.block_entropy(str(p), 4096, 4096, 10)
    assert be[0] == 0.0 and be[1] > 7.5


def test_missing_file_raises(tmp_path):
    with pytest.raises(OSError):
        accel.find_all(str(tmp_path / "nope"), b"x")
