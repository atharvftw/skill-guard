#!/usr/bin/env python3
"""Scan every skill folder under a path (CI mode). Exit 1 if any skill is not INSTALL.

Usage: skill-proof ci [<path>] [--strict]

A skill folder is any folder that holds a SKILL.md. Each one is scanned in its own
work folder. Prints a table; appends it to $GITHUB_STEP_SUMMARY when set.
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKIP = {".git", "node_modules", ".venv", "__pycache__", ".guard-work"}


def find_skills(root):
    found = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP]
        if "SKILL.md" in filenames:
            found.append(dirpath)
            dirnames[:] = []  # a skill's subfolders are part of it
    return sorted(found)


def scan_one(path, strict):
    wd = tempfile.mkdtemp(prefix="skillguard-")
    env = dict(os.environ, GUARD_WORKDIR=wd)
    args = [sys.executable, os.path.join(HERE, "guard.py"), "scan"] + (["--strict"] if strict else []) + [path]
    out = subprocess.run(args, capture_output=True, text=True, env=env).stdout
    verdict = score = "?"
    reasons = []
    for line in out.splitlines():
        if line.startswith("VERDICT:"):
            verdict = line.split(":", 1)[1].strip()
        elif line.startswith("SCORE:"):
            score = line.split("->")[-1].strip()
        elif line.startswith(("REASON:", "TODO:")) and len(reasons) < 2:
            reasons.append(line.split(":", 1)[1].strip()[:110])
    return verdict, score, reasons


def main(argv):
    strict = "--strict" in argv
    argv = [a for a in argv if a != "--strict"]
    root = argv[0] if argv else "."
    skills = find_skills(root)
    if not skills:
        print(f"no skill folders (no SKILL.md) found under {root}")
        return 0
    rows, bad = [], 0
    for s in skills:
        verdict, score, reasons = scan_one(s, strict)
        bad += verdict != "INSTALL"
        rows.append((os.path.relpath(s, root) if s != root else ".", verdict, score, "; ".join(reasons)))
    lines = ["| Skill | Verdict | Score | Why |", "|---|---|---|---|"]
    lines += [f"| {a} | {b} | {c} | {d} |" for a, b, c, d in rows]
    lines += ["", "INSTALL means no known pattern was found by a static scan. It is not a safety guarantee."]
    text = "\n".join(lines)
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as fh:
            fh.write("## Skill Proof\n\n" + text + "\n")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
