#!/usr/bin/env python3
"""Independent LUKS payload cipher for the tests (python `cryptography`).

  luks_judge.py enc|dec IMG MKHEX CIPHER PAYLOAD_OFF SECTOR IV_TWEAK FILE START LEN

enc: encrypts FILE[0:LEN] into IMG at payload byte START (whole sectors).
dec: decrypts IMG payload bytes START..START+LEN into FILE.
CIPHER is the dm-crypt spec without the cipher name: xts-plain64,
cbc-plain64, cbc-plain or cbc-essiv:sha256.
"""
import hashlib
import struct
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def iv_for(mode, mk, unit):
    if mode == "cbc-plain":
        return struct.pack("<I", unit & 0xFFFFFFFF) + bytes(12)
    raw = struct.pack("<Q", unit) + bytes(8)
    if mode == "cbc-essiv:sha256":
        k = hashlib.sha256(mk).digest()
        e = Cipher(algorithms.AES(k), modes.ECB()).encryptor()
        return e.update(raw) + e.finalize()
    return raw


def crypt(mode, mk, unit, data, enc):
    iv = iv_for(mode, mk, unit)
    if mode.startswith("xts"):
        c = Cipher(algorithms.AES(mk), modes.XTS(iv))
    else:
        c = Cipher(algorithms.AES(mk), modes.CBC(iv))
    x = c.encryptor() if enc else c.decryptor()
    return x.update(data) + x.finalize()


def main():
    op, img, mkhex, cipher, poff, ss, tweak, fil, start, length = sys.argv[1:]
    mk = bytes.fromhex(mkhex)
    mode = cipher.split("-", 1)[1] if cipher.startswith("aes-") else cipher
    poff, ss, tweak, start, length = int(poff), int(ss), int(tweak), int(start), int(length)
    assert start % ss == 0 and length % ss == 0
    if op == "enc":
        plain = open(fil, "rb").read()[:length]
        with open(img, "r+b") as f:
            for i in range(0, length, ss):
                unit = tweak + (start + i) // 512
                f.seek(poff + start + i)
                f.write(crypt(mode, mk, unit, plain[i : i + ss], True))
    else:
        out = bytearray()
        with open(img, "rb") as f:
            for i in range(0, length, ss):
                unit = tweak + (start + i) // 512
                f.seek(poff + start + i)
                out += crypt(mode, mk, unit, f.read(ss), False)
        open(fil, "wb").write(out)


main()
