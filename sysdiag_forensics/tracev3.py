from __future__ import annotations

import struct
from typing import Iterator

try:
    import lz4.block as _lz4block
except Exception:
    _lz4block = None

CHUNKSET_TAG = 0x600D
MAGIC_LZ4 = b"bv41"
MAGIC_RAW = b"bv4-"
MAGIC_END = b"bv4$"


class LZ4Error(Exception):
    pass


def lz4_block_decompress(src: bytes, out: bytearray, expected: int) -> None:
    if _lz4block is not None and not out:
        out += _lz4block.decompress(src, uncompressed_size=expected)
        return
    start_len = len(out)
    i = 0
    n = len(src)
    while i < n:
        token = src[i]
        i += 1
        lit = token >> 4
        if lit == 15:
            while True:
                if i >= n:
                    raise LZ4Error("обрив довжини літералів")
                b = src[i]
                i += 1
                lit += b
                if b != 255:
                    break
        if lit:
            if i + lit > n:
                raise LZ4Error("літерали за межами блоку")
            out += src[i:i + lit]
            i += lit
        if i >= n:
            break
        if i + 2 > n:
            raise LZ4Error("обрив зсуву")
        offset = src[i] | (src[i + 1] << 8)
        i += 2
        if offset == 0 or offset > len(out):
            raise LZ4Error("неправильний зсув")
        mlen = (token & 15) + 4
        if (token & 15) == 15:
            while True:
                if i >= n:
                    raise LZ4Error("обрив довжини збігу")
                b = src[i]
                i += 1
                mlen += b
                if b != 255:
                    break
        pos = len(out) - offset
        if offset >= mlen:
            out += out[pos:pos + mlen]
        else:
            pattern = bytes(out[pos:])
            reps = mlen // offset + 1
            out += (pattern * reps)[:mlen]
        if len(out) - start_len > expected + 16:
            raise LZ4Error("перевищено очікуваний розмір")


def _decode_chunkset(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(data)
    while i + 4 <= n:
        magic = data[i:i + 4]
        if magic == MAGIC_END:
            break
        if magic == MAGIC_LZ4:
            dsize, csize = struct.unpack_from("<II", data, i + 4)
            block = data[i + 12:i + 12 + csize]
            lz4_block_decompress(block, out, dsize)
            i += 12 + csize
        elif magic == MAGIC_RAW:
            (size,) = struct.unpack_from("<I", data, i + 4)
            out += data[i + 8:i + 8 + size]
            i += 8 + size
        else:
            break
    return bytes(out)


def iter_decompressed(path: str, max_bytes: int = 2 * 1024 ** 3) -> Iterator[bytes]:
    with open(path, "rb") as fh:
        raw = fh.read()
    i = 0
    n = len(raw)
    total = 0
    while i + 16 <= n:
        tag, _subtag, size = struct.unpack_from("<IIQ", raw, i)
        body_start = i + 16
        body_end = body_start + size
        if size == 0 or body_end > n:
            break
        body = raw[body_start:body_end]
        if tag == CHUNKSET_TAG:
            try:
                blob = _decode_chunkset(body)
            except (LZ4Error, struct.error):
                blob = b""
            if blob:
                total += len(blob)
                yield blob
        else:
            yield body
        if total > max_bytes:
            break
        i = body_end + ((8 - (size % 8)) % 8)


def lz4_literal_compress(data: bytes) -> bytes:
    n = len(data)
    out = bytearray()
    if n >= 15:
        out.append(0xF0)
        rest = n - 15
        while rest >= 255:
            out.append(255)
            rest -= 255
        out.append(rest)
    else:
        out.append(n << 4)
    out += data
    return bytes(out)
