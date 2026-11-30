#!/usr/bin/env python3
"""Broadcom ProgramStore extractor for Technicolor/Ubee firmware.

Handles the container used by the CGA2121E `.p7b` images:

  [optional PKCS#7 / ASN.1 certificate block]
  [92-byte BcmProgramHeader, big-endian]
  [compressed program, length = header.len - 92]
  [zero padding]
  [optional trailing UBI image (linuxapps)]

The compressed program uses Broadcom's LZMA variant: the standard 7-Zip
5-byte coder properties followed by a raw LZMA1 stream (no 8-byte size
field).  Python's ``lzma`` module can decode it with FORMAT_RAW once the
properties are unpacked.

Header layout (Broadcom aeolus, ProgramStore/ProgramStore.h; big-endian):

  0x00 u16 sig      0x02 u16 ctrl     0x04 u16 maj      0x06 u16 min
  0x08 u32 time     0x0C u32 len      0x10 u32 addr     0x14 char name[48]
  0x44 char pad[8]  0x4C u32 len1     0x50 u32 len2     0x54 u16 hcs
  0x56 u16 rsvd     0x58 u32 crc

``ctrl & 7`` selects the compressor: 0 none, 1 LZ, 2 LZO, 4 NRV2D99, 5 LZMA.

Usage:
    python ps_extract.py <firmware.p7b> [-o outdir] [--ubi]
"""
from __future__ import annotations

import argparse
import hashlib
import lzma
import struct
import sys
from pathlib import Path

HDR_LEN = 92
ASN1_SEQ = b"\x30\x82"

COMP_NONE, COMP_LZ, COMP_LZO, COMP_RESERVED, COMP_NRV2D, COMP_LZMA = 0, 1, 2, 3, 4, 5


def crc16_ccitt(data: bytes, crc: int = 0xFFFF) -> int:
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


class ProgramStore:
    def __init__(self, data: bytes, offset: int = 0):
        if len(data) - offset < HDR_LEN:
            raise ValueError("truncated ProgramStore header")
        (self.signature, self.control, self.ver_maj, self.ver_min,
         self.timestamp, self.length, self.loadaddr) = struct.unpack_from(">HHHHIII", data, offset)
        self.filename = data[offset + 0x14:offset + 0x14 + 48].split(b"\0")[0].decode("latin-1")
        self.pad = data[offset + 0x44:offset + 0x4C]
        self.len1, self.len2, self.hcs, self.rsvd, self.crc = struct.unpack_from(">IIHHI", data, offset + 0x4C)
        self.offset = offset
        self._header_bytes = data[offset:offset + HDR_LEN]
        self.data_offset = offset + HDR_LEN
        # The generator writes `length` as the payload length even though the
        # spec says "including this header"; the stream is `length` bytes from
        # data_offset (one byte past the last non-zero byte, which is harmless
        # to the decoder).  Clamp for truncated downloads.
        self.data_end = min(len(data), self.data_offset + self.length)

    @property
    def compression(self) -> int:
        return self.control & 0x7

    @property
    def is_dual(self) -> bool:
        return bool(self.control & 0x0100)

    def header_crc_ok(self) -> bool:
        return crc16_ccitt(self._header_bytes) == self.hcs

    def __repr__(self) -> str:
        return (f"ProgramStore({self.filename!r} len=0x{self.length:x} "
                f"load=0x{self.loadaddr:08x} comp={self.compression} "
                f"off=0x{self.offset:x})")


def _find_header(data: bytes) -> int:
    """Locate the ProgramStore header, skipping an optional ASN.1 block."""
    off = 0
    while off + HDR_LEN <= len(data):
        if data[off:off + 2] == ASN1_SEQ:
            # SEQUENCE, 2-byte length; skip type+len+data+end-of-data+1
            seq_len = int.from_bytes(data[off + 2:off + 4], "big")
            off += seq_len + 7
            continue
        ps = ProgramStore(data, off)
        if ps.length > HDR_LEN and ps.loadaddr >= 0x80000000:
            return off
        break
    raise ValueError("no ProgramStore header found")


def decompress_lzma(payload: bytes) -> bytes:
    """Decode Broadcom's LZMA variant: 5-byte props + raw LZMA1."""
    if len(payload) < 5:
        raise ValueError("truncated LZMA stream")
    props = payload[0]
    dict_size = int.from_bytes(payload[1:5], "little")
    lc = props % 9
    rest = props // 9
    lp, pb = rest % 5, rest // 5
    dec = lzma.LZMADecompressor(
        format=lzma.FORMAT_RAW,
        filters=[{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb,
                  "dict_size": dict_size}],
    )
    out = bytearray()
    buf = payload[5:]
    while True:
        try:
            chunk = dec.decompress(buf, max_length=1 << 20)
        except lzma.LZMAError:
            # 7-Zip streams often have no end marker; keep what decoded.
            break
        buf = b""
        out += chunk
        if dec.eof or (not chunk and dec.needs_input):
            break
    return bytes(out)


def extract(path: Path, outdir: Path, carve_ubi: bool = False) -> dict:
    data = path.read_bytes()
    off = _find_header(data)
    ps = ProgramStore(data, off)
    payload = data[ps.data_offset:ps.data_end]

    info = {
        "header_offset": off,
        "filename": ps.filename,
        "length": ps.length,
        "loadaddr": ps.loadaddr,
        "compression": ps.compression,
        "timestamp": ps.timestamp,
        "crc": ps.crc,
        "hcs_ok": ps.header_crc_ok(),
    }

    outdir.mkdir(parents=True, exist_ok=True)
    stem = path.stem

    if ps.compression == COMP_LZMA:
        image = decompress_lzma(payload)
    elif ps.compression == COMP_NONE:
        image = payload
    else:
        raise SystemExit(f"unsupported compression {ps.compression} "
                         f"(only LZMA=5 and none=0 are implemented)")

    img_path = outdir / f"{stem}.img"
    img_path.write_bytes(image)
    info["image_size"] = len(image)
    info["image_sha256"] = hashlib.sha256(image).hexdigest()

    if carve_ubi:
        ubi = data.find(b"UBI#", ps.data_end)
        if ubi >= 0:
            ubi_path = outdir / f"{stem}.ubi"
            ubi_path.write_bytes(data[ubi:])
            info["ubi_offset"] = ubi
            info["ubi_size"] = len(data) - ubi

    return info


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("firmware", type=Path)
    ap.add_argument("-o", "--outdir", type=Path, default=Path("."))
    ap.add_argument("--ubi", action="store_true", help="also carve the trailing UBI image")
    args = ap.parse_args(argv)

    info = extract(args.firmware, args.outdir, args.ubi)
    print(f"header      : 0x{info['header_offset']:x}")
    print(f"filename    : {info['filename']}")
    print(f"length      : 0x{info['length']:x} ({info['length']})")
    print(f"load address: 0x{info['loadaddr']:08x}")
    print(f"compression : {info['compression']}")
    print(f"header hcs  : {'ok' if info['hcs_ok'] else 'BAD'}")
    print(f"image       : {info['image_size']} bytes  sha256 {info['image_sha256'][:16]}")
    if "ubi_offset" in info:
        print(f"ubi         : 0x{info['ubi_offset']:x} ({info['ubi_size']} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
