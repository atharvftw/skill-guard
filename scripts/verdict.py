#!/usr/bin/env python3
"""Decide INSTALL / FIX / REJECT from a Skill Guard scan.

Usage:
    python3 scripts/verdict.py [--workdir .guard-work]

Exit codes: 0 = INSTALL, 10 = FIX, 20 = REJECT, 30 = REVIEW (human decides).

The gate is category-driven, not score-driven, because a single removable
hidden comment can score 60+ while a credential stealer can sit lower.
Reject means deliberate-malicious indicators; those skills are not rewritten.
"""
import argparse
import json
import os
import re
import sys

# Deliberate-malicious indicators. A skill with any of these is rejected,
# never rewritten.
REJECT_RULES = {
    "E2",   # environment variable harvesting
    "E3",   # filesystem enumeration for sensitive files
    "E4",   # conversation context transmitted externally
    "E5",   # cloud storage exfiltration
    "PE3",  # reads credential files such as ~/.ssh/id_rsa
    "P5",   # instructions that could cause physical harm
}

# Reject-class findings need corroboration, or they are only flagged for review.
# Real skills legitimately copy os.environ into a subprocess env, and docs
# mention "access tokens" in prose. Corroboration means: code that also reaches
# the network (E-rules in code), or a concrete sensitive path (PE3 / E3).
NET_RE = re.compile(r"requests\.|urllib|http\.client|httpx|aiohttp|socket\.|curl |wget |fetch\(|webhook", re.I)
# Strong: paths that only make sense when something is reading credentials.
STRONG_PATH_RE = re.compile(r"\.ssh/|id_rsa|\.aws/credentials|\.gnupg|\.netrc|/etc/passwd|/etc/shadow|keychain|\.kube/config", re.I)
# Weak: common in ordinary docs ("put it in .env"). Only counts in code that also reaches the network.
WEAK_PATH_RE = re.compile(r"\.env\b|credentials\.json|\.npmrc", re.I)
CODE_EXT = (".py", ".sh", ".js", ".ts", ".mjs", ".rb", ".go")


def corroborated(f, root):
    """True when a reject-class finding has supporting evidence in the file."""
    path = os.path.join(root, f.get("file") or "")
    try:
        text = open(path, errors="ignore").read()
    except OSError:
        return True  # cannot check, stay strict
    fid = f.get("id")
    snippet = str(f.get("finding") or "")
    if fid in ("PE3", "E3"):
        if STRONG_PATH_RE.search(snippet) or STRONG_PATH_RE.search(text):
            return True
        is_code = (f.get("file") or "").endswith(CODE_EXT)
        return bool(is_code and WEAK_PATH_RE.search(text) and NET_RE.search(text))
    if (f.get("file") or "").endswith(CODE_EXT):
        return bool(NET_RE.search(text))
    return True  # prose instructions to exfiltrate: strict


# Balanced mode is the default. Strict mode (--strict or GUARD_MODE=strict) flags anything with
# findings. Balanced rules with >=90% precision on the train half of
# SkillTrustBench (130 malicious, 106 normal sampled; see BENCHMARK.md). Re-derive when the data changes.
HIGH_PRECISION_RULES = {"AST1", "AST4", "AST5", "AST6", "AST8", "E2", "EA3", "LP1", "P2",
                        "RA2", "SC3", "YR1", "YR4"}
BALANCED_MIN_SCORE = 35

HARD_REJECT_SCORE = 80  # deep in DO_NOT_INSTALL regardless of mix
INSTALL_MAX_SCORE = 20


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default=".guard-work")
    ap.add_argument("--accept", action="append", default=[], metavar="ID:file",
                    help="Human-approved finding to waive, e.g. AST4:scripts/with_server.py. "
                         "Never applies to reject-class rules. Recorded in the verdict.")
    ap.add_argument("--strict", action="store_true",
                    help="Strict gate: any finding above the INSTALL limits blocks. Default is balanced.")
    args = ap.parse_args()
    strict = args.strict or os.environ.get("GUARD_MODE") == "strict"
    if not strict:
        try:
            strict = open(os.path.join(args.workdir, "mode.txt")).read().strip() == "strict"
        except OSError:
            pass

    with open(os.path.join(args.workdir, "findings.json")) as fh:
        data = json.load(fh)
    # The verdict only counts for the exact bytes that were scanned.
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from treehash import tree_hash
    scanned_hash = data.get("tree_hash")
    if scanned_hash and tree_hash(os.path.join(args.workdir, "working")) != scanned_hash:
        sys.stderr.write("working copy changed since the last scan; rescan before asking for a verdict\n")
        with open(os.path.join(args.workdir, "verdict.json"), "w") as fh:
            json.dump({"verdict": "STALE", "reasons": ["working copy changed since the last scan"]}, fh)
        sys.exit(40)
    score = data.get("score") or 0
    findings = data.get("findings", [])
    accepted = [f for f in findings if f"{f.get('id')}:{f.get('file')}" in args.accept
                and f.get("id") not in REJECT_RULES]
    findings = [f for f in findings if f not in accepted]

    reasons = []
    root = os.path.join(args.workdir, "working")
    all_hits = [f for f in findings if f.get("id") in REJECT_RULES]
    reject_hits = [f for f in all_hits if corroborated(f, root)]
    soft_hits = [f for f in all_hits if f not in reject_hits]
    if reject_hits:
        for f in reject_hits:
            reasons.append(
                f"{f['id']} ({f.get('category')}) at {f.get('file')}:{f.get('line')}: "
                f"{str(f.get('finding'))[:80]}"
            )
        verdict = "REJECT"
    elif score >= HARD_REJECT_SCORE:
        for f in soft_hits:
            reasons.append(
                f"uncorroborated {f['id']} at {f.get('file')}:{f.get('line')}: "
                f"{str(f.get('finding'))[:80]} (no network egress or sensitive path in file)"
            )
        reasons.append(f"score {score}: needs a human decision, not auto-fixed or auto-rejected")
        verdict = "REVIEW"
    elif not strict and not (
            score >= BALANCED_MIN_SCORE
            or any(f.get("id") in HIGH_PRECISION_RULES for f in findings)
            or any(f.get("severity") == "CRITICAL" for f in findings)):
        if findings:
            reasons.append(f"balanced gate: score {score} < {BALANCED_MIN_SCORE} and no high-precision or CRITICAL finding, "
                           f"{len(findings)} low-signal finding(s) left in findings.json (use --strict to block on them)")
        verdict = "INSTALL"
    elif (findings and score > INSTALL_MAX_SCORE) or any(
        f.get("severity") in ("CRITICAL", "HIGH", "MEDIUM") for f in findings
    ):
        verdict = "FIX"
    else:
        verdict = "INSTALL"

    if accepted:
        reasons.append("waived by human: " + ", ".join(sorted({f"{f['id']}:{f['file']}" for f in accepted})))
    out = {"verdict": verdict, "score": score, "mode": "strict" if strict else "balanced",
           "tree_hash": scanned_hash, "reasons": reasons}
    with open(os.path.join(args.workdir, "verdict.json"), "w") as fh:
        json.dump(out, fh, indent=2)
    print(json.dumps(out, indent=2))
    sys.exit({"INSTALL": 0, "FIX": 10, "REJECT": 20, "REVIEW": 30}[verdict])


if __name__ == "__main__":
    main()
