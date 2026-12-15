#!/bin/bash
set -u
. ./snaplib.sh
newvol; cd $M
i=0
while read -r v; do
  i=$((i+1)); d=g$i; mkdir $d; echo "== $d: $v"; sudo $APFSU -m $v $d
  head -c 3000 /dev/urandom > $d/f; sudo $APFSU -Z $d/f
done <<'L'
-pdir -low
-pdir -med
-pdir -high
-pdir -high -video
-pdir -med -document
-pdir -su
-pdir -fault
-pdir -sucontent
-pdir -photo
-pdir -music
-pdir -data
-pdir -mail
-pdir -message
-pdir -book
-pdir -podcast
-pdir -movie
L
cd /; snap 0mc4
