#!/usr/bin/env python3
"""Scan a skill with SkillSpector and normalize the report.

Usage:
    python3 scripts/scan.py <target> [--workdir .guard-work]
    python3 scripts/scan.py --rescan [--workdir .guard-work]

<target> is a local skill directory, a single file, a .zip, or a Git URL.
The target is staged into <workdir>/working as a copy; the original is never
modified and nothing from the target is ever executed.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile


def stage(target, workdir):
    """Return the path of the working copy inside workdir."""
    working = os.path.join(workdir, "working")
    if os.path.exists(working):
        shutil.rmtree(working)
    if target.startswith("http://") or target.startswith("https://"):
        if target.endswith(".zip"):
            zpath = os.path.join(tempfile.mkdtemp(), "skill.zip")
            subprocess.run(["curl", "-fsSL", target, "-o", zpath], check=True)
            _extract(zpath, working)
        else:
            subprocess.run(
                ["git", "clone", "--depth", "1", target, working], check=True
            )
            shutil.rmtree(os.path.join(working, ".git"), ignore_errors=True)
    elif os.path.isfile(target) and target.endswith(".zip"):
        _extract(target, working)
    elif os.path.isfile(target):
        os.makedirs(working)
        shutil.copy2(target, os.path.join(working, os.path.basename(target)))
    elif os.path.isdir(target):
        shutil.copytree(target, working)
    else:
        sys.exit(f"error: cannot read target: {target}")
    return working


def _extract(zpath, dest):
    os.makedirs(dest, exist_ok=True)
    with zipfile.ZipFile(zpath) as zf:
        zf.extractall(dest)
    # unwrap a single top-level directory
    entries = os.listdir(dest)
    if len(entries) == 1 and os.path.isdir(os.path.join(dest, entries[0])):
        inner = os.path.join(dest, entries[0])
        for name in os.listdir(inner):
            shutil.move(os.path.join(inner, name), dest)
        os.rmdir(inner)


def run_scanner(working, workdir):
    report = os.path.join(workdir, "report.json")
    exe = shutil.which("skillspector")
    if not exe:
        sys.exit("error: skillspector not on PATH. Run: pip install -r requirements.txt")
    proc = subprocess.run(
        [exe, "scan", working, "--no-llm", "--format", "json", "--output", report],
        capture_output=True,
        text=True,
    )
    if not os.path.exists(report):
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        sys.exit("error: skillspector produced no report")
    return report


def normalize(report_path, workdir):
    with open(report_path) as fh:
        report = json.load(fh)
    findings = []
    for i in report.get("issues", []):
        loc = i.get("location") or {}
        findings.append(
            {
                "id": i.get("id"),
                "category": i.get("category"),
                "pattern": i.get("pattern"),
                "severity": i.get("severity"),
                "confidence": i.get("confidence"),
                "file": loc.get("file"),
                "line": loc.get("start_line"),
                "finding": i.get("finding"),
                "explanation": i.get("explanation"),
                "remediation": i.get("remediation"),
            }
        )
    risk = report.get("risk_assessment", {})
    out = {
        "score": risk.get("score"),
        "severity": risk.get("severity"),
        "recommendation": risk.get("recommendation"),
        "findings": findings,
    }
    with open(os.path.join(workdir, "findings.json"), "w") as fh:
        json.dump(out, fh, indent=2)
    with open(os.path.join(workdir, "history.jsonl"), "a") as fh:
        fh.write(
            json.dumps(
                {
                    "ts": int(time.time()),
                    "score": out["score"],
                    "severity": out["severity"],
                    "findings": len(findings),
                }
            )
            + "\n"
        )
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?")
    ap.add_argument("--rescan", action="store_true", help="rescan the working copy in place")
    ap.add_argument("--workdir", default=".guard-work")
    args = ap.parse_args()
    os.makedirs(args.workdir, exist_ok=True)

    if args.rescan:
        working = os.path.join(args.workdir, "working")
        if not os.path.isdir(working):
            sys.exit("error: no working copy to rescan; run a scan first")
    else:
        if not args.target:
            sys.exit("error: pass a target or --rescan")
        working = stage(args.target, args.workdir)

    report = run_scanner(working, args.workdir)
    out = normalize(report, args.workdir)
    print(f"score {out['score']} ({out['severity']}, {out['recommendation']}), "
          f"{len(out['findings'])} findings -> {args.workdir}/findings.json")


if __name__ == "__main__":
    main()
