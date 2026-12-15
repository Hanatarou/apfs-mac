#!/bin/bash
# INODE_PURGEABLE_MARK_CHILDREN: what happens to children made in a folder marked with -pdir
set -u
. ./snaplib.sh
newvol; cd $M
mkdir e0 e1 e2 e3 e4 outside
sudo $APFSU -m -pdir e0
sudo $APFSU -m -high -pdir e1
sudo $APFSU -m -pdir -video e2
sudo $APFSU -m -pdir e3; sudo $APFSU -m -clear e3
sudo $APFSU -m -pdir e4; sudo $APFSU -m -low e4
head -c 5000 /dev/urandom > outside/src; head -c 5000 /dev/urandom > outside/mv1; head -c 100 /dev/urandom > outside/ex
sudo $APFSU -m -low outside/ex
cd e0
head -c 3000 /dev/urandom > c1
: > c2
head -c 3000 /dev/urandom > c3; echo more >> c3
head -c 3000 /dev/urandom > c4; truncate -s 100 c4
head -c 3000 /dev/urandom > c5; head -c 200 /dev/urandom > c5
cp ../outside/src c6
mv ../outside/mv1 .
cp ../outside/ex c7
cp -c c1 c8
ln c1 c1-link
mkdir sub; : > sub/x
ln -s c1 sym
mv c3 c3r
head -c 8000 /dev/urandom > c9; sudo chmod 600 c9; xattr -w user.k v c9
cd ..
for d in e0 e1 e2 e3 e4; do echo "== $d"; sudo $APFSU -Z $d; for c in $d/*; do printf "%s: " $c; sudo $APFSU -Z $c 2>&1; done; done
cd /; snap 0mc2; cd $M
rm e0/c2; head -c 400 /dev/urandom >> e0/c9; sync
cd /; snap 1mc2
