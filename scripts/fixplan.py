#!/usr/bin/env python3
"""Build a step-by-step fix plan from findings, ordered worst first.

Usage:
    python3 scripts/fixplan.py [--workdir .guard-work] [--playbooks playbooks]

Writes <workdir>/fix-plan.md: one section per finding with the scanner's
evidence and the matching playbook's fix steps embedded.
"""
import argparse
import json
import os
import sys

# Rule-ID prefix -> playbook file
PLAYBOOK_BY_PREFIX = [
    # Specific prefixes first: "P" would otherwise swallow PE3 and "E" never sees E-rules.
    (("TM", "AST", "PE", "RA", "AS"), "dangerous-code.md"),
    (("MP",), "prompt-injection.md"),
    (("P",), "prompt-injection.md"),
    (("AR",), "prompt-injection.md"),
    (("E",), "data-exfiltration.md"),
    (("SC",), "supply-chain.md"),
    (("LP", "MCP"), "mcp-permissions.md"),
]

CATEGORY_TO_PLAYBOOK = {
    "Dangerous Code": "dangerous-code.md",
    "Description Mismatch": "description-mismatch.md",
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
HERE = os.path.dirname(os.path.abspath(__file__))


def playbook_for(finding):
    rid = finding.get("id") or ""
    for prefixes, pb in PLAYBOOK_BY_PREFIX:
        if rid.startswith(prefixes):
            return pb
    return CATEGORY_TO_PLAYBOOK.get(finding.get("category") or "", "description-mismatch.md")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default=".guard-work")
    ap.add_argument("--playbooks", default=os.path.join(HERE, "..", "playbooks"))
    args = ap.parse_args()

    with open(os.path.join(args.workdir, "findings.json")) as fh:
        findings = json.load(fh)["findings"]
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.get("severity"), 4), f.get("id") or ""))

    lines = ["# Fix plan", ""]
    for n, f in enumerate(findings, 1):
        pb = playbook_for(f)
        lines.append(f"## {n}. {f.get('id')} ({f.get('severity')}) - {f.get('pattern')}")
        lines.append(f"- Where: `{f.get('file')}` line {f.get('line')}")
        lines.append(f"- Evidence: {str(f.get('finding'))[:200]}")
        lines.append(f"- Scanner says: {f.get('remediation')}")
        lines.append(f"- Playbook: `{os.path.join('playbooks', pb)}`")
        pb_path = os.path.join(args.playbooks, pb)
        if os.path.exists(pb_path):
            with open(pb_path) as fh:
                lines += ["", fh.read().strip(), ""]
        lines.append("")
    out = os.path.join(args.workdir, "fix-plan.md")
    with open(out, "w") as fh:
        fh.write("\n".join(lines))
    print(f"{len(findings)} findings -> {out}")


if __name__ == "__main__":
    main()
