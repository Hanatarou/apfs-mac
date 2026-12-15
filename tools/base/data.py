"""Deterministic, compressible test data for the fixture images.

Every 4 KiB block starts with 32 bytes of SHA-256 over (seed, block number), so
no two blocks are alike (a wrong extent, a swapped block or a short copy is
always detected), and is filled with repeating text, so the images compress to
a few MB with xz.
"""
import hashlib

BLOCK = 4096


def blob(seed, n):
    """n bytes of data identified by `seed`; same seed, same bytes."""
    if isinstance(seed, str):
        seed = seed.encode()
    out = bytearray()
    i = 0
    while len(out) < n:
        head = hashlib.sha256(seed + b":" + str(i).encode()).digest()
        fill = (b"RawFSManager fixture %d\n" % i) * 200
        out += head + fill[: BLOCK - len(head)]
        i += 1
    return bytes(out[:n])
