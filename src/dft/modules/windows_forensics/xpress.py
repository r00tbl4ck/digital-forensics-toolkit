"""Pure-Python LZXPRESS Huffman decompressor ([MS-XCA] section 2.2.4).

Used for Windows 8/10/11 compressed Prefetch files ("MAM\\x04" header).
On Windows, ntdll!RtlDecompressBufferEx is used instead when available.
"""
from __future__ import annotations

import struct


def _build_table(lengths):
    """Canonical Huffman decoding table: 32768 entries indexed by the next 15 bits."""
    table = [None] * 32768
    code = 0
    for bits in range(1, 16):
        for sym in range(512):
            if lengths[sym] == bits:
                start = code << (15 - bits)
                count = 1 << (15 - bits)
                for i in range(start, start + count):
                    table[i] = (sym, bits)
                code += 1
        code <<= 1
    return table


def decompress(data: bytes, out_size: int) -> bytes:
    out = bytearray()
    pos = 0
    n = len(data)
    while len(out) < out_size:
        if pos + 256 > n:
            raise ValueError("truncated Huffman table")
        lengths = []
        for b in data[pos:pos + 256]:
            lengths.append(b & 0xF)
            lengths.append(b >> 4)
        table = _build_table(lengths)
        pos += 256
        if pos + 4 > n:
            raise ValueError("truncated stream")
        bitbuf = (struct.unpack_from("<H", data, pos)[0] << 16) | struct.unpack_from("<H", data, pos + 2)[0]
        pos += 4
        extra = 16
        chunk_end = min(len(out) + 65536, out_size)
        while len(out) < chunk_end:
            entry = table[bitbuf >> 17]
            if entry is None:
                raise ValueError("invalid Huffman code")
            sym, bits = entry
            bitbuf = (bitbuf << bits) & 0xFFFFFFFF
            extra -= bits
            if extra < 0:
                if pos + 2 > n:
                    if len(out) >= out_size:
                        break
                    raise ValueError("truncated stream")
                bitbuf |= struct.unpack_from("<H", data, pos)[0] << (-extra)
                pos += 2
                extra += 16
            if sym < 256:
                out.append(sym)
                continue
            sym -= 256
            length = sym & 0xF
            off_bits = sym >> 4
            if length == 15:
                length = data[pos]
                pos += 1
                if length == 255:
                    length = struct.unpack_from("<H", data, pos)[0]
                    pos += 2
                    if length == 0:
                        length = struct.unpack_from("<I", data, pos)[0]
                        pos += 4
                    length -= 15
                length += 15
            length += 3
            offset = ((bitbuf >> 16) >> (16 - off_bits)) | (1 << off_bits) if off_bits else 1
            if off_bits:
                bitbuf = (bitbuf << off_bits) & 0xFFFFFFFF
                extra -= off_bits
                if extra < 0:
                    bitbuf |= struct.unpack_from("<H", data, pos)[0] << (-extra)
                    pos += 2
                    extra += 16
            start = len(out) - offset
            if start < 0:
                raise ValueError("invalid match offset")
            for i in range(length):
                out.append(out[start + i])
    return bytes(out[:out_size])


def decompress_mam(blob: bytes) -> bytes:
    sig, size = struct.unpack_from("<4sI", blob, 0)
    if sig[:3] != b"MAM":
        raise ValueError("not a MAM compressed file")
    payload = blob[8:]
    if sig[3] & 0x80:  # CRC present
        payload = blob[12:]
    try:
        import ctypes
        ntdll = ctypes.WinDLL("ntdll")  # type: ignore[attr-defined]
        ws = ctypes.c_ulong()
        ntdll.RtlGetCompressionWorkSpaceSize(4, ctypes.byref(ws), ctypes.byref(ctypes.c_ulong()))
        work = ctypes.create_string_buffer(ws.value)
        out = ctypes.create_string_buffer(size)
        final = ctypes.c_ulong()
        if ntdll.RtlDecompressBufferEx(4, out, size, payload, len(payload), ctypes.byref(final), work) == 0:
            return out.raw[:final.value]
    except (AttributeError, OSError):
        pass
    return decompress(payload, size)
