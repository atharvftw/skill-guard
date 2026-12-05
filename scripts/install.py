#!/usr/bin/env python3
"""Install a cleaned skill after an INSTALL verdict, bound to the bytes that were scanned.

Usage: python3 scripts/install.py <working-copy> <skills-destination> [--workdir .guard-work]

Refuses unless: the last verdict is INSTALL, the working copy still matches the scanned
hash, it has no symlinks, and the destination does not already exist. The skill is
installed under its own name (SKILL.md frontmatter name, else the source name), and a
REPORT.md is written next to it.
"""
import argparse
import json
import os
import re
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from treehash import find_symlinks, tree_hash  # noqa: E402


def die(msg):
    sys.stderr.write(f"refusing to install: {msg}\n")
    sys.exit(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("dest")
    ap.add_argument("--workdir", default=".guard-work")
    a = ap.parse_args()

    try:
        verdict = json.load(open(os.path.join(a.workdir, "verdict.json")))
        findings = json.load(open(os.path.join(a.workdir, "findings.json")))
        meta = json.load(open(os.path.join(a.workdir, "meta.json")))
    except (OSError, ValueError):
        die("no scan, verdict or metadata in " + a.workdir)
    if verdict.get("verdict") != "INSTALL":
        die(f"last verdict is {verdict.get('verdict')}, not INSTALL")
    if not os.path.isdir(a.src):
        die(f"{a.src} is not a folder")
    if find_symlinks(a.src):
        die("the skill contains symlinks")
    scanned = verdict.get("tree_hash") or findings.get("tree_hash")
    if not scanned or tree_hash(a.src) != scanned:
        die("the files changed after the scan that produced this verdict; rescan first")

    name = meta.get("name") or ""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name) or name in ("working", ".", ".."):
        die(f"unsafe or missing skill name {name!r}")
    target = os.path.join(a.dest, name)
    if os.path.lexists(target):
        die(f"{target} already exists")
    os.makedirs(a.dest, exist_ok=True)
    shutil.copytree(a.src, target, symlinks=True)

    history = [json.loads(l) for l in open(os.path.join(a.workdir, "history.jsonl"))]
    first, last = history[0], history[-1]
    lines = ["# Skill Guard report", "",
             f"- Installed: {time.strftime('%Y-%m-%d %H:%M')}",
             f"- Gate: {verdict.get('mode', 'balanced')}",
             f"- Rounds: {len(history)}",
             f"- Score: {first['score']} ({first['severity']}) -> {last['score']} ({last['severity']})",
             f"- Remaining findings: {last['findings']}",
             f"- Content hash: {scanned}",
             "- Meaning: no known pattern was found by a static scan. This is not a safety guarantee.", ""]
    with open(os.path.join(target, "REPORT.md"), "w") as fh:
        fh.write("\n".join(lines))
    print(f"installed {name} -> {target} (score {findings.get('score')})")


if __name__ == "__main__":
    main()
