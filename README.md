# Skill Guard

Scan an AI agent skill, fix what the scan finds through step-by-step guardrails, rescan until clean, and only then install it.

Detection comes from [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector) (71 patterns, 17 categories, 0-100 risk score). SkillSpector answers "is this skill safe to install?" Skill Guard adds the half that does the work: per-finding fix playbooks, a rescan loop, and a gated install.

## Setup

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 scripts/scan.py <skill-folder | file | zip | git-url>
python3 scripts/verdict.py        # INSTALL, FIX, or REJECT with reasons
python3 scripts/fixplan.py        # step-by-step fix plan in .guard-work/fix-plan.md
```

Then fix the working copy in `.guard-work/working` following the plan, rescan with `python3 scripts/scan.py --rescan`, and repeat (at most 3 rounds) until the verdict is INSTALL. Show the diff, get an OK, and:

```bash
bash scripts/install.sh .guard-work/working <skills-destination>
```

The installer refuses to run unless the last verdict is INSTALL, and writes a REPORT.md (rounds, before/after score) next to the installed skill.

## The verdict gate

- **REJECT**: deliberate-malicious indicators (environment harvesting, sensitive-file enumeration, context leakage, cloud exfiltration, credential-file reads, harmful instructions) or a score of 80+. These skills are not rewritten; they are reported and dropped.
- **FIX**: anything else with findings, or a score above 20.
- **INSTALL**: score 20 or under and nothing MEDIUM or worse.

## Fix playbooks

One per finding category in `playbooks/`: prompt injection and hidden instructions, data exfiltration, supply chain, dangerous code, MCP permissions and tool poisoning, and description mismatch. Each maps SkillSpector rule IDs to concrete fix steps and the safe replacement pattern.

## Safety rails

- The target skill's code is never executed. All analysis is static.
- Fixes edit the actual instruction or code path. A patch that only adds an "ask the user first" warning does not count; research on skill patching shows agents bypass those.
- The original skill is never modified; work happens on a copy, and every round leaves a diff.

## Tests

```bash
bash tests/run-tests.sh
```

Four fixtures: a clean skill (INSTALL), a hidden-instruction skill (FIX, then clean after the fix), a vulnerable-dependency skill (FIX, then clean after pinning), and a malicious skill (REJECT).

## Not in v1

SkillSpector's optional LLM semantic pass (needs a provider key), a CI/GitHub Action, and a hosted or registry version.

## License

Apache 2.0, matching SkillSpector.

## One command

```
python3 scripts/guard.py scan <skill>     # prints VERDICT, SCORE, TODO, NEXT
python3 scripts/guard.py autofix          # mechanical fixes + rescan
python3 scripts/guard.py accept ID:file   # human-approved waiver
```
See SKILL.md for the exact steps an agent follows, and COMPARISON.md for how this stacks up.
