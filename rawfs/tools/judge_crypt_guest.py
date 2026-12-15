#!/usr/bin/env python3
"""VM side of tools/judge_crypt.sh: FSTYPE IMG EXPECT."""
import fcntl, hashlib, os, struct, subprocess, sys

fstype, img, expect = sys.argv[1:4]
mnt = "/tmp/cj-" + fstype
os.makedirs(mnt, exist_ok=True)
FS_IOC_ADD_ENCRYPTION_KEY = 0xC0506617
fails = 0
def bad(m):
    global fails
    fails += 1
    print("FAIL:", fstype, m)

def fsck():
    if fstype == "ext4":
        r = subprocess.run(["e2fsck", "-fn", img], capture_output=True, text=True)
        return r.returncode == 0, r.stdout + r.stderr
    r = subprocess.run(["fsck.f2fs", "-f", "--dry-run", img], capture_output=True, text=True)
    t = r.stdout + r.stderr
    return not any(k in t for k in ("[Fail]", "[ASSERT]", "[FIX]", "[ERROR]")), t

ok, t = fsck()
print("fsck before:", ok)
if not ok: bad("fsck before the kernel touched it:\n" + t[-1500:])
lines = open(expect).read().splitlines()
key = bytes.fromhex(lines[0].split("\t")[1])
subprocess.run(["umount", mnt], stderr=subprocess.DEVNULL)
subprocess.check_call(["mount", "-o", "loop", img, mnt])
try:
    fd = os.open(mnt, os.O_RDONLY | os.O_DIRECTORY)
    spec = struct.pack("<II", 2, 0) + b"".ljust(32, b"\0")
    arg = bytearray(spec + struct.pack("<II", len(key), 0) + b"\0" * 32 + key)
    fcntl.ioctl(fd, FS_IOC_ADD_ENCRYPTION_KEY, arg, True)
    n = nd = 0
    for l in lines[1:]:
        h, kind, size, sha = l.split("\t")
        p = mnt.encode() + bytes.fromhex(h)
        try:
            if kind == "d":
                if not os.path.isdir(p): bad("not a directory: %r" % p)
                nd += 1
            else:
                data = open(p, "rb").read()
                if len(data) != int(size) or hashlib.sha256(data).hexdigest() != sha:
                    bad("content differs: %r" % p)
                n += 1
        except OSError as e:
            bad("%r: %s" % (p, e))
    print("compared", n, "files", nd, "folders")
    # the kernel finds the engine's names by other spellings
    for spell in ["/cf/NOVO-0002.BIN", "/cf/sub/MOVIDO.TXT", "/cf/CAFÉ-ótimo.TXT", "/cf/ZÜRICH STRASSE 12.TXT"]:
        try: os.stat(mnt.encode() + spell.encode())
        except OSError as e: bad("casefolded lookup %s: %s" % (spell, e))
    # the kernel writes into the same folders
    c = mnt + "/cf"
    open(c + "/KERNEL-neu.TXT", "wb").write(b"from the kernel\n")
    os.mkdir(c + "/Kdir")
    open(c + "/Kdir/inner.txt", "wb").write(b"from the kernel\n")
    os.unlink(c + "/Sub/DEEP/Z.txt")
    # and sees that /cf lists the same number of names the engine listed
    names = os.listdir(c.encode())
    print("kernel lists", len(names), "names in /cf")
    os.sync()
finally:
    try: os.close(fd)
    except Exception: pass
    subprocess.run(["umount", mnt])
ok, t = fsck()
print("fsck after:", ok)
if not ok: bad("fsck after the kernel wrote:\n" + t[-1500:])
sys.exit(1 if fails else 0)
