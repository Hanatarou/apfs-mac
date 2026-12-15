#!/bin/bash
Q=/home/claude/vm2/q; mkdir -p $Q; rm -f $Q/*
cd /home/claude/vm2 && nohup qemu-system-x86_64 -m 2048 -smp 2 -nographic -no-reboot \
  -kernel x/boot/vmlinuz-6.19.14-061914-generic -initrd initrd.gz \
  -virtfs local,path=/,mount_tag=host,security_model=passthrough,id=host,multidevs=remap \
  -append "console=ttyS0 quiet panic=-1 runcmd=/home/claude/vm2/guest_serve.sh" > /tmp/vmserve2.log 2>&1 &
echo $! > /tmp/vmserve2.pid
