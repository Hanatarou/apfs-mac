#!/usr/bin/env python3
"""Runs a job directory inside a real FreeBSD VM (qemu TCG, no KVM needed).

    tools/fbsd_job.sh JOBDIR            (wrapper: fetches the image, runs this)

JOBDIR holds `run.sh` and the files it needs. The VM boots the stock FreeBSD
15.1 amd64 VM image (qemu `snapshot=on`: the image never changes). JOBDIR is
handed over as a tar on a raw virtio disk (vtbd1), unpacked to /job, and
`sh /job/run.sh` runs as root on the serial console (console.log). Whatever
the script leaves in /job/res is tarred onto a second raw disk (vtbd2) and
comes back as JOBDIR/res.

The stock image's loader only talks on the serial line when told so, and its
console input needs slow typing under TCG: the loader is interrupted and
`set console=comconsole` typed one key at a time.
Environment: FBSD_IMG (raw image), FBSD_TIMEOUT (seconds for run.sh, default
3600), FBSD_MEM (MiB, default 1024), FBSD_OUT_MB (size of the result disk,
default 1024).
"""
import os, sys, io, tarfile, time, subprocess
import pexpect

job = os.path.abspath(sys.argv[1])
img = os.environ.get("FBSD_IMG", "/home/claude/fbsdvm/fbsd.raw")
timeout = int(os.environ.get("FBSD_TIMEOUT", "3600"))
mem = os.environ.get("FBSD_MEM", "1024")
out_mb = int(os.environ.get("FBSD_OUT_MB", "1024"))
tmp = f"{job}/.vm"
os.makedirs(tmp, exist_ok=True)

buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as t:
    for n in sorted(os.listdir(job)):
        if n in (".vm", "res", "console.log"):
            continue
        t.add(os.path.join(job, n), arcname=n)
data = buf.getvalue()
data += b"\0" * (-len(data) % 512) + b"\0" * 1048576
open(f"{tmp}/in.img", "wb").write(data)
outp = f"{tmp}/out.img"
with open(outp, "wb") as f:
    f.truncate(out_mb << 20)

cmd = ["qemu-system-x86_64", "-m", mem, "-smp", "2", "-cpu", "qemu64", "-machine", "pc",
       "-accel", "tcg,thread=multi,tb-size=256", "-display", "none", "-nographic", "-monitor", "none", "-nic", "none",
       "-drive", f"file={img},format=raw,if=virtio,snapshot=on",
       "-drive", f"file={tmp}/in.img,format=raw,if=virtio,snapshot=on",
       "-drive", f"file={outp},format=raw,if=virtio,cache=writethrough"]
log = open(f"{job}/console.log", "wb")
p = pexpect.spawn(cmd[0], cmd[1:], timeout=900, logfile=log, encoding=None)
t0 = time.time()
def slow(s):
    for ch in s:
        p.send(bytes([ch])); time.sleep(0.3)
p.expect(b"Autoboot in", timeout=600)
p.send(b"\x1b")
p.expect(b"OK ", timeout=120)
slow(b"set console=comconsole\r"); time.sleep(3)
slow(b"boot\r")
p.expect(b"login: ", timeout=1800)
p.send(b"root\r")
p.expect(b"# ", timeout=300)
p.send(b"stty -echo; PS1='FBSD> '; export PS1\r")
p.expect(b"FBSD> ")
p.send(b"mkdir -p /job && tar xf /dev/vtbd1 -C /job && echo UNPACKED-$?\r")
p.expect(rb"UNPACKED-0", timeout=900)
p.expect(b"FBSD> ")
p.send(b"sh /job/run.sh < /dev/null; echo JOBEXIT-$?\r")
p.expect(rb"JOBEXIT-(\d+)", timeout=timeout)
rc = int(p.match.group(1))
p.expect(b"FBSD> ")
p.send(b"mkdir -p /job/res; tar cf /dev/vtbd2 -C /job/res . && echo PACKED-$?; sync\r")
p.expect(rb"PACKED-0", timeout=900)
p.expect(b"FBSD> ")
p.send(b"poweroff\r")
try:
    p.expect(pexpect.EOF, timeout=300)
except pexpect.TIMEOUT:
    p.terminate(force=True)
log.close()
res = f"{job}/res"
os.makedirs(res, exist_ok=True)
subprocess.run(["tar", "xf", outp, "-C", res], check=True)
os.remove(outp)
print(f"job done in {time.time()-t0:.0f}s, run.sh exit {rc}; results in {res}")
sys.exit(0 if rc == 0 else 1)
