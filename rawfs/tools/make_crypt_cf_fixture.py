#!/usr/bin/env python3
"""Runs in the Linux VM: mounts an ext4/f2fs image that has BOTH encryption and
casefold, makes a casefolded directory, gives it an fscrypt v2 policy with the
kernel's own ioctls, and fills it with names that exercise the keyed dirhash
(SipHash of the casefolded name). Writes a manifest (name as hex, type, size,
sha256) of what a reader must see once unlocked. Usage:
  make_crypt_cf_fixture.py FSTYPE IMG OUTDIR NAME
"""
import fcntl, hashlib, os, random, struct, subprocess, sys

fstype, img, outdir, name = sys.argv[1:5]
mnt = "/tmp/cfx-mnt-" + name
os.makedirs(mnt, exist_ok=True)
os.makedirs(outdir, exist_ok=True)

def sha512(b): return hashlib.sha512(b).digest()
KEY = sha512(b"rawfs-test-cf-v2")
FS_IOC_ADD_ENCRYPTION_KEY = 0xC0506617
FS_IOC_SET_ENCRYPTION_POLICY = 0x800C6613

def add_key(fd, raw):
    spec = struct.pack("<II", 2, 0) + b"".ljust(32, b"\0")
    arg = bytearray(spec + struct.pack("<II", len(raw), 0) + b"\0" * 32 + raw)
    fcntl.ioctl(fd, FS_IOC_ADD_ENCRYPTION_KEY, arg, True)
    return bytes(arg[8:24])

def set_policy_v2(path, ident):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    pol = struct.pack("<BBBBB3s16s", 2, 1, 4, 0, 0, b"\0\0\0", ident)
    fcntl.ioctl(fd, FS_IOC_SET_ENCRYPTION_POLICY, pol)
    os.close(fd)

rnd = random.Random(4321)
def blob(n): return bytes(rnd.getrandbits(8) for _ in range(n))

manifest = []
def rec(rel, kind, data=b"", extra=""):
    h = hashlib.sha256(data).hexdigest() if kind == "f" else "-"
    manifest.append("\t".join([rel.hex(), kind, str(len(data)) if kind == "f" else "0", h, extra]))

def wf(root, rel, data):
    path = os.path.join(root, rel)
    with open(path, "wb") as f: f.write(data)
    rec(os.path.relpath(path, mnt).encode() if isinstance(path, str) else path, "f", data)

def fill(root):
    """root and names are bytes, so invalid UTF-8 names go through unchanged."""
    def wfb(rel, data):
        p = root + b"/" + rel
        with open(p, "wb") as f: f.write(data)
        rec(p[len(mnt.encode()):], "f", data)
    def mdb(rel):
        p = root + b"/" + rel
        os.mkdir(p)
        rec(p[len(mnt.encode()):], "d")
        return p
    # plain ASCII, mixed case
    wfb(b"Hello.TXT", b"hello\n")
    wfb(b"lower.txt", blob(100))
    wfb(b"UPPER.TXT", blob(5000))
    wfb(b"MixedCase.Dat", blob(70000))
    # precomposed and decomposed accents; special foldings
    wfb("Ação.txt".encode(), b"a\n")
    wfb("ÁRVORE.txt".encode(), b"b\n")
    wfb("Ação2.txt".encode(), b"c\n")
    wfb("Straße.txt".encode(), b"d\n")
    wfb("ǅemal.txt".encode(), b"e\n")
    wfb("Ωμέγα-ΣΑΣ.txt".encode(), b"f\n")
    wfb("日本語テスト.txt".encode(), b"g\n")
    wfb("İstanbul.txt".encode(), b"h\n")
    # not valid UTF-8: the kernel hashes the name as opaque bytes
    wfb(b"bad-\xff\xfe-name", b"i\n")
    wfb(b"\xc3", b"j\n")
    # long names: with 4 bytes of dirhash the F2FS i_name has room up to 251
    wfb(b"A" * 100 + b".a", blob(10))
    wfb(b"b" * 240 + b".bbb", blob(10))
    wfb(b"C" * 247 + b".ccc", blob(10))
    wfb(b"D" * 251 + b".dd", blob(10))
    wfb(b"e" * 255, blob(10))
    # subdirectories get their own nonce (so their own dirhash key)
    sub = mdb(b"Sub")
    wfb(b"Sub/inner.TXT", b"inner\n")
    sub2 = mdb(b"Sub/DEEP")
    wfb(b"Sub/DEEP/Z.txt", b"z\n")
    # enough entries to make the directory indexed (ext4 htree, F2FS levels)
    many = mdb(b"Many")
    for i in range(600):
        n = ("File-%04d.TXT" if i % 3 == 0 else "file-%04d.txt") % i
        wfb(b"Many/" + n.encode(), b"%d\n" % i)
    big = mdb(b"Big")
    for i in range(3000):
        n = ("Ã%05d-N" if i % 2 == 0 else "ã%05d-n") % i
        wfb(b"Big/" + n.encode(), b"")
    os.sync()

def main():
    subprocess.run(["umount", mnt], stderr=subprocess.DEVNULL)
    subprocess.check_call(["mount", "-o", "loop", img, mnt])
    keyid = ""
    try:
        fd = os.open(mnt, os.O_RDONLY | os.O_DIRECTORY)
        p = mnt + "/cf"
        os.mkdir(p)
        subprocess.check_call(["chattr", "+F", p])
        ident = add_key(fd, KEY)
        set_policy_v2(p, ident)
        keyid = ident.hex()
        rec(b"/cf", "d")
        fill(p.encode())
        # the kernel must find every name by a differently-cased spelling
        checks = [b"HELLO.txt", b"lower.TXT", b"upper.txt", "AÇÃO.TXT".encode(),
                  "STRASSE.TXT".encode(), b"many/FILE-0001.TXT", b"sub/INNER.txt"]
        for c in checks:
            os.stat(p.encode() + b"/" + c)
        with open(mnt + "/plain.txt", "w") as f: f.write("not encrypted\n")
        os.sync()
    finally:
        try: os.close(fd)
        except Exception: pass
        subprocess.run(["sync"])
        if subprocess.run(["umount", mnt]).returncode: subprocess.run(["umount", "-l", mnt])
    with open(outdir + "/" + name + ".manifest", "w") as f:
        f.write("#key\t/cf\tv2:%s\t%s\n" % (keyid, KEY.hex()))
        for line in manifest: f.write(line + "\n")

main()
