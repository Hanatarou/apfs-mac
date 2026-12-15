#!/usr/bin/env python3
"""Builds a GPT (with protective MBR) on top of an already-populated disk
image. Two Linux-data partitions are declared:
  part-a: LBA 2048..34815   (16 MiB)
  part-b: LBA 34816..100351 (32 MiB)

Usage: make_gpt.py <disk.img>
"""
import os
import struct
import sys
import zlib


def guid_bytes(t: str) -> bytes:
    parts = t.split("-")
    d1, d2, d3 = parts[0], parts[1], parts[2]
    rest = "".join(parts[3:])
    return struct.pack("<IHH", int(d1, 16), int(d2, 16), int(d3, 16)) + bytes.fromhex(rest)


LINUX_FS = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"


def build_gpt(path: str) -> None:
    ss = 512
    num_lbas = os.path.getsize(path) // ss
    with open(path, "r+b") as f:
        entries = bytearray()
        parts = [
            (2048, 32768, "part-a"),
            (34816, 65536, "part-b"),
        ]
        for first, nsect, name in parts:
            e = bytearray(128)
            e[0:16] = guid_bytes(LINUX_FS)
            e[16:32] = bytes(range(1, 17))
            struct.pack_into("<QQ", e, 32, first, first + nsect - 1)
            e[56:56 + len(name) * 2] = name.encode("utf-16-le")
            entries += e
        hdr = bytearray(92)
        hdr[0:8] = b"EFI PART"
        struct.pack_into("<I", hdr, 8, 0x00010000)
        struct.pack_into("<I", hdr, 12, 92)
        struct.pack_into("<I", hdr, 16, 0)
        struct.pack_into("<Q", hdr, 24, 1)
        struct.pack_into("<Q", hdr, 32, num_lbas - 1)
        struct.pack_into("<Q", hdr, 40, 34)
        struct.pack_into("<Q", hdr, 48, num_lbas - 34)
        hdr[56:72] = guid_bytes("9A1B2C3D-4E5F-4A6B-8C7D-1E2F3A4B5C6D")
        struct.pack_into("<Q", hdr, 72, 2)
        struct.pack_into("<I", hdr, 80, 128)
        struct.pack_into("<I", hdr, 84, 128)
        struct.pack_into("<I", hdr, 88, zlib.crc32(entries))
        struct.pack_into("<I", hdr, 16, zlib.crc32(hdr))
        f.seek(ss)
        f.write(hdr)
        f.seek(2 * ss)
        f.write(entries)
        mbr = bytearray(512)
        mbr[446 + 4] = 0xEE
        struct.pack_into("<I", mbr, 446 + 8, 1)
        struct.pack_into("<I", mbr, 446 + 12, min(num_lbas - 1, 0xFFFFFFFF))
        mbr[510:512] = b"\x55\xAA"
        f.seek(0)
        f.write(mbr)
    print(f"GPT written to {path}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: make_gpt.py <disk.img>")
        sys.exit(2)
    build_gpt(sys.argv[1])
