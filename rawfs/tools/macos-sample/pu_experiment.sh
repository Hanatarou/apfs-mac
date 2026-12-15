#!/bin/bash
# Purgeable / sync-root / cow-exempt flags made by Apple's own apfs.util
set -u
. ./snaplib.sh
sw_vers; uname -a
sudo $APFSU -h 2>&1 | head -40
newvol; cd $M
head -c 10000 /dev/urandom > a; head -c 300000 /dev/urandom > b; head -c 5000 /dev/urandom > c; : > e; mkdir d; head -c 7000 /dev/urandom > d/in
cd /; snap 0plain; cd $M
echo "== mark a low"; sudo $APFSU -m -low a; echo rc=$?
echo "== mark b med photo"; sudo $APFSU -m -med -photo b; echo rc=$?
echo "== mark c high data"; sudo $APFSU -m -high -data c; echo rc=$?
echo "== mark e (empty)"; sudo $APFSU -m -low e; echo rc=$?
echo "== mark dir d"; sudo $APFSU -m -low d; echo rc=$?
for f in a b c e d; do echo "== -Z $f"; sudo $APFSU -Z $f; done
echo "== -G"; sudo $APFSU -G $M
ls -leO@ $M > $OUT/ls-1marked.txt 2>&1
cd /; snap 1marked; cd $M
echo more >> a; head -c 1000 /dev/urandom | dd of=b bs=1 seek=100 conv=notrunc 2>/dev/null; mv c c2; cp -c b b-clone; ln c2 c2-hard 2>&1
for f in a b c2 b-clone; do echo "== -Z after change $f"; sudo $APFSU -Z $f; done
cd /; snap 2changed; cd $M
echo "== sync root / cow exempt / dir stats"; mkdir sr; sudo $APFSU -r sr; echo rc=$?; sudo $APFSU -Y sr
head -c 3000 /dev/urandom > z; sudo $APFSU -z z; echo rc=$?
mkdir ms; sudo $APFSU -M ms; echo rc=$?
head -c 2000 /dev/urandom > sr/f; sudo $APFSU -m -low sr/f; sudo $APFSU -Z sr/f
cd /; snap 3misc; cd $M
echo "== clear"; sudo $APFSU -m -clear a; echo rc=$?; sudo $APFSU -Z a
echo "== kill/purge single file b (-K)"; sudo $APFSU -K b; echo rc=$?; ls -leO@ b 2>&1
cd /; snap 4cleared
