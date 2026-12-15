#!/bin/bash
set -u
. ./snaplib.sh
newvol; cd $M
mkdir e0 e1 e2 e3 outside
sudo $APFSU -m -pdir e0
sudo $APFSU -m -high -pdir e1
sudo $APFSU -m -pdir -video e2
sudo $APFSU -m -pdir e3; sudo $APFSU -m -clear e3
head -c 6000 /dev/urandom > e1/f; head -c 6000 /dev/urandom > e2/f; head -c 6000 /dev/urandom > e3/f
head -c 700 /dev/urandom > outside/plain; head -c 700 /dev/urandom > outside/hlsrc; head -c 900 /dev/urandom > outside/pur
sudo $APFSU -m -high -video outside/pur
ln outside/hlsrc e0/hl
mv outside/pur e0/pur
cd e0
head -c 3000 /dev/urandom > t1; head -c 3000 /dev/urandom > t2; echo x >> t2
sleep 6
echo x >> t1
head -c 3000 /dev/urandom > t3; sleep 6; head -c 100 /dev/urandom | dd of=t3 conv=notrunc 2>/dev/null
head -c 3000 /dev/urandom > t4; sleep 6; chmod 600 t4; mv t4 t4r
mkdir ../e0b; mv t2 ../e0b/t2out
cd ..
for d in e0 e1 e2 e3; do echo "== $d"; for c in $d/*; do printf "%s: " $c; sudo $APFSU -Z $c 2>&1; done; done
sudo $APFSU -Z e0b/t2out
cd /; snap 0mc3
