#!/usr/bin/env python3
"""Runs a job inside a real NetBSD 1.6.2 (i386) VM, the last NetBSD whose newfs
still lays out cylinder groups with rotational tables (-c -k -l -n -t -u).

    tools/nbsd162_job.py JOBDIR --disk NAME=MB [--floppies DIR]

JOBDIR has `run.sh` (plain /bin/sh of the install ramdisk: no head, tail, grep,
stat there) and optionally `tree.tar` (a ustar tar, extracted by run.sh). The VM
boots the two stock install floppies (boot-com1.fs, boot-com2.fs from
archive.netbsd.org, serial console), leaves sysinst through "x: Exit Install
System" and runs run.sh in the shell. wd0 is the blank disk NAME (kept as
JOBDIR/out/NAME.img), wd1 holds tree.tar raw, wd2 holds run.sh as a tar.
Text between `@@BEGIN name` and `@@END name` lines goes to JOBDIR/res/name.
"""
import os, re, sys, io, socket, tarfile, time, argparse, urllib.request
import pexpect

ap = argparse.ArgumentParser()
ap.add_argument("job")
ap.add_argument("--disk", required=True)
ap.add_argument("--floppies", default=os.environ.get("NBSD162_DIR", "/home/claude/nbsdvm/n162"))
ap.add_argument("--timeout", type=int, default=3600)
a = ap.parse_args()
job = os.path.abspath(a.job)
tmp, out = f"{job}/.vm", f"{job}/out"
os.makedirs(tmp, exist_ok=True); os.makedirs(out, exist_ok=True)
name, mb = a.disk.split("=")
with open(f"{out}/{name}.img", "wb") as f:
    f.truncate(int(mb) << 20)

def tar_of(path, arc):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.USTAR_FORMAT) as t:
        t.add(path, arcname=arc)
    d = b.getvalue()
    return d + b"\0" * (-len(d) % 512) + b"\0" * 65536

tree = f"{job}/tree.tar"
open(f"{tmp}/tree.img", "wb").write(open(tree, "rb").read() + b"\0" * 65536 if os.path.exists(tree) else b"\0" * 65536)
open(f"{tmp}/run.img", "wb").write(tar_of(f"{job}/run.sh", "run.sh"))

mon = f"{tmp}/mon.sock"
cmd = ["qemu-system-i386", "-m", "128", "-fda", f"{a.floppies}/boot-com1.fs", "-boot", "a",
       "-display", "none", "-nographic", "-monitor", f"unix:{mon},server=on,wait=off", "-nic", "none",
       "-drive", f"file={out}/{name}.img,format=raw,if=ide,index=0,cache=writethrough",
       "-drive", f"file={tmp}/tree.img,format=raw,if=ide,index=1",
       "-drive", f"file={tmp}/run.img,format=raw,if=ide,index=2"]
log = open(f"{job}/console.log", "wb")
p = pexpect.spawn(cmd[0], cmd[1:], timeout=600, logfile=log, encoding=None)
t0 = time.time()
p.expect(b"insert disk 2", timeout=600)
m = socket.socket(socket.AF_UNIX)
for _ in range(50):
    try:
        m.connect(mon); break
    except OSError:
        time.sleep(0.2)
time.sleep(1)
m.send(f"change floppy0 {a.floppies}/boot-com2.fs raw\n".encode()); time.sleep(3)
m.send(b"info block\n"); time.sleep(3)
p.send(b"\r")
p.expect(b"Exit Install System", timeout=900)
time.sleep(5)
p.send(b"x"); time.sleep(3); p.send(b"\r")
p.expect(b"# ", timeout=120)
time.sleep(1)
p.send(b"stty -echo\r"); time.sleep(1)
p.send(b"cd /tmp; dd if=/dev/rwd2d bs=64k 2>/dev/null | tar xf - && echo UNPACKED-$?\r")
p.expect(b"UNPACKED-0", timeout=120)
p.send(b"sh /tmp/run.sh < /dev/null; echo JOBEXIT-$?\r")
p.expect(rb"JOBEXIT-(\d+)", timeout=a.timeout)
rc = int(p.match.group(1))
p.send(b"sync; sync; halt\r")
time.sleep(5)
p.terminate(force=True)
log.close()
txt = open(f"{job}/console.log", "rb").read().decode("latin-1").replace("\r", "")
os.makedirs(f"{job}/res", exist_ok=True)
for mt in re.finditer(r"@@BEGIN (\S+)\n(.*?)@@END \1\n", txt, re.S):
    open(f"{job}/res/{mt.group(1)}", "w", encoding="latin-1").write(mt.group(2))
print(f"job done in {time.time()-t0:.0f}s, run.sh exit {rc}; image {out}/{name}.img, text in {job}/res")
sys.exit(0 if rc == 0 else 1)
