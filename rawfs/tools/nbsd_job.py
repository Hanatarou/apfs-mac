#!/usr/bin/env python3
"""Runs a job directory inside a real NetBSD VM (qemu TCG, no KVM needed).

    tools/nbsd_job.py JOBDIR [--disk NAME=MB]... [--judge NAME=FILE]...

JOBDIR holds `run.sh` and the files it needs. The VM boots the stock NetBSD
amd64 live image (qemu `snapshot=on`: the image never changes). The job
directory is handed over as a tar on a raw disk (wd1), unpacked to /job, and
`sh /job/run.sh` runs as root on the serial console (logged in
JOBDIR/console.log).

  --disk NAME=MB    a blank raw disk of MB mebibytes (wd2, then wd3); the guest
                    sees /dev/rwd2a ... and JOBDIR/NAME.img has the bytes
                    afterwards (every write goes straight to the file).
  --judge NAME=FILE an existing image attached the same way but on a throw-away
                    overlay, so a judge may mount or repair it freely.
  --rw NAME=FILE    an existing image attached the same way but written in place
                    (give it a copy): the guest's changes stay in FILE.
  --out DIR         where NAME.img files go (default JOBDIR/out).

Text results: whatever run.sh writes between the lines `@@BEGIN name` and
`@@END name` on the console is saved as JOBDIR/res/name.

If run.sh prints `@@CRASH` the VM is killed on the spot: the disks keep exactly
what the guest had written so far, a real crash image.

The live image must show its boot loader on the serial console:
tools/nbsd_prep_live.sh downloads it and patches boot.cfg (`consdev com0`).
"""
import os, re, sys, io, tarfile, time, argparse
import pexpect

ap = argparse.ArgumentParser()
ap.add_argument("job")
ap.add_argument("--live", default=os.environ.get("NBSD_LIVE", "/home/claude/nbsdvm/live.img"))
ap.add_argument("--timeout", type=int, default=3600)
ap.add_argument("--mem", type=int, default=1024)
ap.add_argument("--disk", action="append", default=[])
ap.add_argument("--judge", action="append", default=[])
ap.add_argument("--rw", action="append", default=[])
ap.add_argument("--out", default=None)
a = ap.parse_args()
job = os.path.abspath(a.job)
out = os.path.abspath(a.out or f"{job}/out")
tmp = f"{job}/.vm"
os.makedirs(tmp, exist_ok=True)
os.makedirs(out, exist_ok=True)

buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
    for n in sorted(os.listdir(job)):
        if n in (".vm", "res", "out", "console.log"):
            continue
        t.add(os.path.join(job, n), arcname=n)
data = buf.getvalue()
data += b"\0" * (-len(data) % 512) + b"\0" * 1048576
open(f"{tmp}/in.img", "wb").write(data)

cmd = ["qemu-system-x86_64", "-m", str(a.mem), "-smp", "2", "-cpu", "qemu64", "-machine", "pc",
       "-accel", "tcg,thread=multi", "-display", "none", "-nographic", "-monitor", "none", "-nic", "none",
       "-drive", f"file={a.live},format=raw,if=ide,index=0,snapshot=on",
       "-drive", f"file={tmp}/in.img,format=raw,if=ide,index=1"]
extra = []
for d in a.disk:
    n, mb = d.split("=")
    p = f"{out}/{n}.img"
    with open(p, "wb") as f:
        f.truncate(int(mb) << 20)
    extra.append((p, ""))
for d in a.judge:
    n, path = d.split("=")
    extra.append((os.path.abspath(path), ",snapshot=on"))
for d in a.rw:
    n, path = d.split("=")
    extra.append((os.path.abspath(path), ""))
assert len(extra) <= 2, "only wd2 and wd3 are free"
for i, (p, o) in enumerate(extra):
    cmd += ["-drive", f"file={p},format=raw,if=ide,index={2 + i},cache=writethrough{o}"]

log = open(f"{job}/console.log", "wb")
p = pexpect.spawn(cmd[0], cmd[1:], timeout=900, logfile=log, encoding=None)
t0 = time.time()
p.expect(b"login: ", timeout=900)
p.send(b"root\r")
p.expect(b"netbsd# ", timeout=300)
p.send(b"stty -echo; PS1='NBSD> '; export PS1\r")
p.expect(b"NBSD> ")
p.send(b"mkdir /job && dd if=/dev/rwd1d bs=64k 2>/dev/null | tar xf - -C /job && echo UNPACKED-$?\r")
p.expect(b"UNPACKED-0", timeout=300)
p.expect(b"NBSD> ")
p.send(b"sh /job/run.sh < /dev/null; echo JOBEXIT-$?\r")
i = p.expect([rb"JOBEXIT-(\d+)", rb"@@CRASH"], timeout=a.timeout)
crashed = i == 1
rc = 0
if crashed:
    p.terminate(force=True)
else:
    rc = int(p.match.group(1))
    p.expect(b"NBSD> ")
    p.send(b"sync; halt -p\r")
    try:
        p.expect(pexpect.EOF, timeout=180)
    except pexpect.TIMEOUT:
        p.terminate(force=True)
log.close()
txt = open(f"{job}/console.log", "rb").read().decode("latin-1").replace("\r", "")
os.makedirs(f"{job}/res", exist_ok=True)
for m in re.finditer(r"@@BEGIN (\S+)\n(.*?)@@END \1\n", txt, re.S):
    open(f"{job}/res/{m.group(1)}", "w", encoding="latin-1").write(m.group(2))
print(f"job done in {time.time()-t0:.0f}s, run.sh exit {rc}{', VM killed on @@CRASH' if crashed else ''}; "
      f"images in {out}, text in {job}/res")
sys.exit(0 if rc == 0 else 1)
