#!/bin/bash
# What sets INODE_PURGEABLE_MARK_CHILDREN (0x2000000) and what it does to new children
set -u
. ./snaplib.sh
sw_vers
sudo $APFSU 2>&1 | head -60
newvol; cd $M
mkdir d1 d2 d3 d4 d5 d6
for o in "-m -low" "-m -high" "-m -pdir" "-m -su" "-m -sucontent" "-m -fault"; do :; done
sudo $APFSU -m -low d1 ; echo rc=$?
sudo $APFSU -m -pdir d2; echo rc=$?
sudo $APFSU -m -su d3; echo rc=$?
for d in d1 d2 d3; do head -c 3000 /dev/urandom > $d/child; mkdir $d/sub; echo "== $d"; sudo $APFSU -Z $d; sudo $APFSU -Z $d/child; sudo $APFSU -Z $d/sub; done
# purge-related folder verbs
for v in -p -mc -markchildren -c -children -d -dir -P; do echo "-- try $v"; sudo $APFSU $v d4 2>&1 | head -3; done
sudo $APFSU -h 2>&1 | head -60
cd /; snap 0mc
