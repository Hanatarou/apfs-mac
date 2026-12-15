#!/usr/bin/env python3
"""Checks the live list of a ZFS clone against the clone's own blocks.
   livelist_check.py DIR POOL DATASET ORIGIN_TXG
The kernel's rule: the live list, ALLOC entries minus FREE entries, names
exactly the blocks of the clone born after its origin snapshot (it frees
those when it destroys the clone). `zdb` of the exported pool is the reader.
Exit status 0 when both sets are equal."""
import re, subprocess, sys

d, pool, ds, origin = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])

def zdb(*a):
    return subprocess.run(["zdb", "-e", "-p", d, *a], capture_output=True, text=True, cwd="/tmp").stdout

BP = re.compile(r'\bL\d+\s+((?:\d+:[0-9a-f]+:[0-9a-f]+ )+)([0-9a-f]+)L/([0-9a-f]+)P F=(\d+) B=(\d+)/(\d+)')
LE = re.compile(r'^\s+((?:\d+:[0-9a-f]+:[0-9a-f]+ )+)([0-9a-f]+)L/([0-9a-f]+)P F=(\d+) B=(\d+)/(\d+)(.*FREE)?')

def first(dvas):
    return dvas.split()[0]

# the clone's blocks born after the origin
text = zdb(pool + "/" + ds, "-dddddd")
born = {}
for l in text.splitlines():
    m = BP.search(l)
    if m and "EMBEDDED" not in l:
        b = int(m.group(5))
        if b > origin:
            born[first(m.group(1))] = (m.group(2), b)
m = re.search(r'rootbp DVA\[0\]=<([0-9a-f:]+)>.*?birth=(\d+)L', text)
if m and int(m.group(2)) > origin:
    born[m.group(1)] = ("root", int(m.group(2)))

# the live list, as `zdb` prints it for the dataset
count = {}
live = False
for l in text.splitlines():
    if l.strip().startswith("Livelist:"):
        live = True
        continue
    if live and l.lstrip().startswith("Object"):
        break
    if not live:
        continue
    m = LE.match(l)
    if not m:
        continue
    k = first(m.group(1))
    count[k] = count.get(k, 0) + (-1 if m.group(7) else 1)
net = {k: v for k, v in count.items() if v > 0}
neg = [k for k, v in count.items() if v < 0]
if neg:
    print("freed on the live list more often than allocated:", neg[:5])
miss = sorted(set(born) - set(net))
extra = sorted(set(net) - set(born))
print(f"clone blocks born after txg {origin}: {len(born)}, live list net: {len(net)}")
print("in the clone, not on the live list:", len(miss), miss[:5])
print("on the live list, not in the clone:", len(extra), extra[:5])
sys.exit(0 if not miss and not extra and not neg else 1)
