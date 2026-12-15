#!/usr/bin/env python3
"""Prints a tree: path, type, mode, links, size, then sha256 (files) or the
target (symlinks). Directories list no content."""
import hashlib, os, stat, sys
root = sys.argv[1]
def walk(d, rel):
    for name in sorted(os.listdir(d)):
        if rel == "" and name == "lost+found":
            continue
        p = os.path.join(d, name); r = rel + "/" + name
        st = os.lstat(p)
        m = st.st_mode
        if stat.S_ISDIR(m):
            print(f"{r}\td\t{m & 0o7777:o}\t{st.st_nlink}\t0\t-")
            walk(p, r)
        elif stat.S_ISLNK(m):
            print(f"{r}\tl\t{m & 0o7777:o}\t{st.st_nlink}\t{st.st_size}\t{os.readlink(p)}")
        elif stat.S_ISREG(m):
            h = hashlib.sha256(open(p, "rb").read()).hexdigest()
            print(f"{r}\tf\t{m & 0o7777:o}\t{st.st_nlink}\t{st.st_size}\t{h}")
walk(root, "")
