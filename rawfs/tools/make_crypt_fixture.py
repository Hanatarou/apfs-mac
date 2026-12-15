#!/usr/bin/env python3
"""Runs in the Linux VM: mounts an ext4/f2fs image, makes fscrypt folders with
the kernel's own ioctls, writes test files and a manifest (path, type, size,
sha256) of what a reader must see once unlocked. Usage:
  make_crypt_fixture.py FSTYPE IMG OUTDIR NAME
"""
import ctypes, fcntl, hashlib, os, struct, subprocess, sys, random

fstype, img, outdir, name = sys.argv[1:5]
mnt = "/tmp/cfx-mnt-" + name
os.makedirs(mnt, exist_ok=True)
os.makedirs(outdir, exist_ok=True)

def sha512(b): return hashlib.sha512(b).digest()
KEYS = {"v2": sha512(b"rawfs-test-v2"), "v1": sha512(b"rawfs-test-v1"), "v2b": sha512(b"rawfs-test-v2b")[:32], "v1b": sha512(b"rawfs-test-v1b")}

FS_IOC_ADD_ENCRYPTION_KEY = 0xC0506617
FS_IOC_SET_ENCRYPTION_POLICY = 0x800C6613

def add_key(fd, raw, descriptor=None):
    spec_type = 2 if descriptor is None else 1
    spec = struct.pack("<II", spec_type, 0) + (descriptor or b"").ljust(32, b"\0")
    arg = bytearray(spec + struct.pack("<II", len(raw), 0) + b"\0" * 32 + raw)
    fcntl.ioctl(fd, FS_IOC_ADD_ENCRYPTION_KEY, arg, True)
    return bytes(arg[8:24])  # identifier

def set_policy_v2(path, ident, contents=1, names=4, flags=0, dun=0):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    pol = struct.pack("<BBBBB3s16s", 2, contents, names, flags, dun, b"\0\0\0", ident)
    fcntl.ioctl(fd, FS_IOC_SET_ENCRYPTION_POLICY, pol)
    os.close(fd)

def set_policy_v1(path, desc, contents=1, names=4, flags=0):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    pol = struct.pack("<BBBB8s", 0, contents, names, flags, desc)
    fcntl.ioctl(fd, FS_IOC_SET_ENCRYPTION_POLICY, pol)
    os.close(fd)

rnd = random.Random(1234)
def blob(n): return bytes(rnd.getrandbits(8) for _ in range(n))

def fill(root, manifest, rel):
    """Writes the same tree under root; records it in the manifest."""
    def rec(path, kind, data=b"", extra=""):
        h = hashlib.sha256(data).hexdigest() if kind == "f" else "-"
        manifest.append("\t".join([rel + path, kind, str(len(data)) if kind == "f" else "0", h, extra]))
    def wf(path, data):
        with open(root + path, "wb") as f: f.write(data)
        rec(path, "f", data)
    def md(path):
        os.makedirs(root + path, exist_ok=True); rec(path, "d")
    for n, size in [("empty", 0), ("one", 1), ("small.txt", 37), ("b4095", 4095), ("b4096", 4096), ("b4097", 4097),
                    ("mid.bin", 100000), ("big.bin", 1500000)]:
        wf("/" + n, blob(size) if n != "small.txt" else b"hello encrypted world\nline two\n\xc3\xa9\n")
    md("/dir1"); md("/dir1/dir2"); md("/dir1/dir2/dir3")
    wf("/dir1/dir2/dir3/deep.txt", b"deep file\n" * 50)
    wf("/dir1/accent-éè-日本.txt", b"unicode name\n")
    wf("/" + "L" * 200 + ".txt", b"long name\n")
    wf("/name with spaces.txt", b"spaces\n")
    # sparse: data, hole, data
    with open(root + "/sparse.bin", "wb") as f:
        f.write(b"A" * 4096); f.seek(4096 * 10); f.write(b"B" * 5000)
    with open(root + "/sparse.bin", "rb") as f: d = f.read()
    rec("/sparse.bin", "f", d)
    os.symlink("small.txt", root + "/link-short"); rec("/link-short", "l", b"", "small.txt")
    target = "dir1/dir2/dir3/deep.txt" + "x" * 80
    os.symlink(target, root + "/link-long"); rec("/link-long", "l", b"", target)
    os.link(root + "/small.txt", root + "/hard.txt")
    with open(root + "/hard.txt", "rb") as f: rec("/hard.txt", "f", f.read())
    md("/many")
    for i in range(400):
        wf("/many/file-%04d" % i, b"%d\n" % i)
    os.sync()

def main():
    subprocess.run(["umount", mnt], stderr=subprocess.DEVNULL)
    subprocess.check_call(["mount", "-o", "loop", img, mnt])
    manifests = {}
    try:
        fd = os.open(mnt, os.O_RDONLY | os.O_DIRECTORY)
        plans = []
        # (folder, policy kind, contents mode, names mode, flags, key name)
        if name.endswith("ino"):
            plans = [("ino64", "v2", 1, 4, 0x08, "v2"), ("ino32", "v2", 1, 4, 0x10, "v2b")]
        else:
            plans = [("v2xts", "v2", 1, 4, 0, "v2"), ("v1xts", "v1", 1, 4, 0, "v1"), ("v1cust", "v1c", 1, 4, 0, "v1b")]
        for (folder, kind, cm, nm, fl, kname) in plans:
            p = mnt + "/" + folder
            os.mkdir(p)
            ident = add_key(fd, KEYS[kname]) if kind == "v2" else None
            if kind in ("v1", "v1c"):
                desc = sha512(sha512(KEYS[kname]))[:8] if kind == "v1" else bytes.fromhex("0123456789abcdef")
                add_key(fd, KEYS[kname], desc)
                set_policy_v1(p, desc, cm, nm, fl)
                keyid = "v1:" + desc.hex()
            else:
                try:
                    set_policy_v2(p, ident, cm, nm, fl)
                except OSError as e:
                    print("policy failed", folder, e); os.rmdir(p); continue
                keyid = "v2:" + ident.hex()
            m = []
            fill(p, m, "/" + folder)
            manifests[folder] = (keyid, kname, m)
        # an unencrypted file next to them
        with open(mnt + "/plain.txt", "w") as f: f.write("not encrypted\n")
        os.sync()
    finally:
        subprocess.run(["sync"])
        if subprocess.run(["umount", mnt]).returncode: subprocess.run(["umount", "-l", mnt])
    with open(outdir + "/" + name + ".manifest", "w") as f:
        for folder, (keyid, kname, m) in manifests.items():
            f.write("#key\t/%s\t%s\t%s\n" % (folder, keyid, KEYS[kname].hex()))
            for line in m: f.write(line + "\n")
        f.write("/plain.txt\tf\t14\t%s\t\n" % hashlib.sha256(b"not encrypted\n").hexdigest())

main()
