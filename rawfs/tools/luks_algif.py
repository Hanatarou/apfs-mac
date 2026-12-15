#!/usr/bin/env python3
"""Independent LUKS payload cipher for the tests: the Linux kernel's own
implementation of the cipher, reached through the AF_ALG socket interface
(no root needed). Exit code 77: the kernel has no such cipher.

  luks_algif.py enc|dec IMG MKHEX CIPHER PAYLOAD_OFF SECTOR IV_TWEAK FILE START LEN

Same arguments as luks_judge.py, but CIPHER is the whole dm-crypt spec
(`serpent-xts-plain64`, `twofish-cbc-essiv:sha256`, ...).
enc: encrypts FILE[0:LEN] into IMG at payload byte START (whole sectors).
dec: decrypts IMG payload bytes START..START+LEN into FILE.
"""
import hashlib
import socket
import struct
import sys


def alg_crypt(name, key, iv, data, enc):
    s = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
    try:
        s.bind(("skcipher", name))
        s.setsockopt(socket.SOL_ALG, socket.ALG_SET_KEY, key)
        op, _ = s.accept()
        try:
            op.sendmsg_afalg(
                [data],
                op=socket.ALG_OP_ENCRYPT if enc else socket.ALG_OP_DECRYPT,
                iv=iv,
            )
            out = b""
            while len(out) < len(data):
                out += op.recv(len(data) - len(out))
            return out
        finally:
            op.close()
    finally:
        s.close()


def iv_for(alg, mode, mk, unit):
    if mode == "plain":
        return struct.pack("<I", unit & 0xFFFFFFFF) + bytes(12)
    raw = struct.pack("<Q", unit) + bytes(8)
    if mode == "plain64be":
        return bytes(8) + struct.pack(">Q", unit)
    if mode == "essiv:sha256":
        k = hashlib.sha256(mk).digest()
        return essiv_block(alg, k, raw)
    return raw


def essiv_block(alg, k, raw):
    # one block through the bare cipher: ECB of one block
    s = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
    try:
        s.bind(("skcipher", "ecb(%s)" % alg))
        s.setsockopt(socket.SOL_ALG, socket.ALG_SET_KEY, k)
        op, _ = s.accept()
        try:
            op.sendmsg_afalg([raw], op=socket.ALG_OP_ENCRYPT)
            return op.recv(16)
        finally:
            op.close()
    finally:
        s.close()


def crypt(spec, mk, unit, data, enc):
    alg, chain, ivmode = spec.split("-", 2)
    iv = iv_for(alg, ivmode, mk, unit)
    return alg_crypt("%s(%s)" % (chain, alg), mk, iv, data, enc)


def main():
    op, img, mkhex, spec, poff, ss, tweak, fil, start, length = sys.argv[1:]
    mk = bytes.fromhex(mkhex)
    poff, ss, tweak, start, length = int(poff), int(ss), int(tweak), int(start), int(length)
    assert start % ss == 0 and length % ss == 0
    try:
        if op == "enc":
            plain = open(fil, "rb").read()[:length]
            with open(img, "r+b") as f:
                for i in range(0, length, ss):
                    unit = tweak + (start + i) // 512
                    f.seek(poff + start + i)
                    f.write(crypt(spec, mk, unit, plain[i : i + ss], True))
        else:
            out = bytearray()
            with open(img, "rb") as f:
                for i in range(0, length, ss):
                    unit = tweak + (start + i) // 512
                    f.seek(poff + start + i)
                    out += crypt(spec, mk, unit, f.read(ss), False)
            open(fil, "wb").write(out)
    except (OSError, AttributeError) as e:
        print("AF_ALG: %s" % e, file=sys.stderr)
        sys.exit(77)


main()
