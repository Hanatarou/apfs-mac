# hfs_judge_verify.py MANIFEST MOUNTPOINT: the mounted volume against the
# manifest of tests/all/hfs_judge.rs (paths are hex MacRoman bytes).
import hashlib
import os
import sys

man, mnt = sys.argv[1], sys.argv[2].encode()
bad = 0
want = 0
for line in open(man):
    f = line.rstrip("\n").split("\t")
    p = mnt + b"/" + bytes.fromhex(f[1])
    want += 1
    try:
        if f[0] == "D":
            if not os.path.isdir(p):
                bad += 1
                print("MISMATCH dir", f[1])
        else:
            d = open(p, "rb").read()
            if hashlib.sha256(d).hexdigest() != f[2] or len(d) != int(f[3]):
                bad += 1
                print("MISMATCH content", f[1], len(d))
    except OSError as e:
        bad += 1
        print("MISMATCH", f[1], e)
have = sum(len(dn) + len(fn) for _, dn, fn in os.walk(mnt))
if have != want:
    bad += 1
    print("MISMATCH count", have, want)
print("VERIFY", "BAD" if bad else "OK", want, "entries")
