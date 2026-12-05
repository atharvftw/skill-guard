#!/usr/bin/env python3
"""Content hash of a skill folder. Used to bind an install to the exact bytes that were scanned.

Usage: python3 scripts/treehash.py <folder>
Symlinks are hashed by their target text and never followed.
"""
import hashlib
import os
import sys


def tree_hash(root):
    h = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if os.path.islink(path):
                h.update(f"L {rel} -> {os.readlink(path)}\n".encode())
                continue
            h.update(f"F {rel}\n".encode())
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            h.update(b"\n")
    return h.hexdigest()


def find_symlinks(root):
    found = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            p = os.path.join(dirpath, name)
            if os.path.islink(p):
                found.append(os.path.relpath(p, root))
    return sorted(found)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    print(tree_hash(sys.argv[1]))
