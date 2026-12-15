#!/bin/bash
modprobe -S 6.8.0-155-generic nls_utf8; echo nls=$?
set -u
OUT=/tmp/gen/hfsplus
TREE=/tmp/au/fixtures/hfsplus-tree
WORK=$OUT/.hfsplus-work
mk() { local f="$OUT/$1"; shift; local mib="$1"; shift; rm -f "$f"; truncate -s "${mib}M" "$f"; mkfs.hfsplus "$@" "$f" >/dev/null; }
mk hfsplus-linux-x.img 48 -s -v LinuxX
mk hfsplus-linux-w.img 48 -w -J -v LinuxW
mk hfsplus-linux-512.img 48 -b 512 -n c=8192,e=1024,a=4096 -J -v Small
mk hfsplus-linux-16k.img 160 -b 16384 -n c=32768,e=4096,a=32768 -J -v Big16k
mkdir -p /mnt/h
fill() {
    mount -t hfsplus -o "$2" "$OUT/$1" /mnt/h || { echo "MOUNT FAILED $1"; return; }
    mkdir /mnt/h/frag
    for i in $(seq 0 399); do head -c 12288 /dev/zero > /mnt/h/frag/f$i; done
    sync
    for i in $(seq 0 2 399); do rm /mnt/h/frag/f$i; done
    sync
    cp "$TREE/frag-big.bin" /mnt/h/frag/big
    (cd "$TREE" && cp -a . /mnt/h/)
    chown 501:20 /mnt/h/text.txt
    chmod 0600 /mnt/h/text.txt
    chown -h 502:12 /mnt/h/links/rel-link
    chmod 0750 /mnt/h/sizes
    chattr +i /mnt/h/sizes/s1 || echo "chattr +i failed"
    chattr +a /mnt/h/sizes/s511 || echo "chattr +a failed"
    python3 "$WORK/setx.py" /mnt/h/text.txt user.small "small value"
    python3 "$WORK/setx.py" /mnt/h/text.txt user.big "@$TREE/sizes/s4095" 3000
    python3 "$WORK/setx.py" /mnt/h/text.txt osx.com.example.mac "mac name space"
    python3 "$WORK/setx.py" /mnt/h/names user.dir "on a folder"
    printf 'the resource fork' > /mnt/h/text.txt/rsrc
    cp "$TREE/sizes/s65536" /mnt/h/sizes/s4096/rsrc 2>/dev/null || cat "$TREE/sizes/s65536" > /mnt/h/sizes/s4096/rsrc
    sync
    umount /mnt/h
    echo "FILLED $1"
}
fill hfsplus-linux-x.img rw
fill hfsplus-linux-w.img rw,force
fill hfsplus-linux-512.img rw,force
fill hfsplus-linux-16k.img rw,force
