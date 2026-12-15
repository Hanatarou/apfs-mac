# Runs in the VM (hfs module, hfsprogs): finds the kernel's comparison order
# of the 256 MacRoman bytes by creating one-byte names and reading the
# directory back in catalog order. Prints "CLASSES: ..." for the engine.
W=/mnt/hfso; mkdir -p $W; mount -t tmpfs tmpfs $W
modprobe hfs; truncate -s 8M $W/d.img; mkfs.hfs $W/d.img >/dev/null
L=$(losetup -f --show $W/d.img); M=/mnt/hfsom; mkdir -p $M; mount -t hfs $L $M
python3 - <<'PY'
import os
M=b'/mnt/hfsom'
made=[]
for b in range(1,256):
    if b in (0x2f,0x3a): continue
    try:
        open(M+b'/'+bytes([b]),'w').close(); made.append(b)
    except OSError as e: pass
# classes: names that resolve to the same file
cls={}
for b in range(1,256):
    if b in (0x2f,0x3a): continue
    for m in made:
        if os.path.exists(M+b'/'+bytes([b])) and os.path.samefile(M+b'/'+bytes([b]),M+b'/'+bytes([m])):
            cls[b]=m; break
order=[x[0] for x in (os.fsencode(n) for n in os.listdir(M)) ]
order=[bytes(n)[0] for n in map(os.fsencode,os.listdir(M))]
print('MADE',len(made)); print('ORDER',order); print('CLS',{b:cls.get(b) for b in range(1,256)})
PY
umount $M
