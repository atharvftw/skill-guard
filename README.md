# Skill Guard

A fix-and-gate layer for agent skill scanning. Scan a skill before you install it, fix what the scan finds through step-by-step guardrails, rescan until clean, and only then install.

Skill Guard adds per-finding fix playbooks, a rescan loop, a verdict gate (INSTALL, FIX, REJECT, REVIEW) and a gated installer. Scan findings come from [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector), which is installed as a dependency.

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

## Measured results and limits

Full tables and caveats are in [BENCHMARK.md](BENCHMARK.md). Short version, on a stratified 260-case sample of SkillTrustBench (120 malicious, 100 normal, 40 suspicious), static scan only:

| Mode | Malicious caught | Normal skills wrongly flagged |
|---|---|---|
| Default gate (anything but INSTALL) | 98% | 71% |
| `GUARD_MODE=balanced` | 90% | 23% |

Set `GUARD_MODE=balanced` to use the second gate. Limits, stated plainly:

- One benchmark, 260 of its 556 cases. Not a guarantee on skills you will meet in the wild.
- Cisco's own adversarial test of this scanner family found static recall far lower (7.7% at HIGH severity). Treat the numbers above as benchmark-specific.
- Findings come from SkillSpector. Skill Guard adds the gate, the fix loop and the install check, not a new detection engine.
- A clean result means "no known pattern", never "safe".
- Network: `scripts/guard.py` queries pypi.org and api.osv.dev for dependency checks, and SkillSpector itself still sends dependency names and versions to api.osv.dev in static mode. The skill code is never sent.
- In a small hand-picked check, an LLM second opinion caught 4 of 4 malicious skills the static scan missed and called no normal skill malicious. That is 20 cases, directional only.

## Not in v1

A built-in LLM pass (SkillSpector's own needs a provider key; Skill Guard runs static only), a CI/GitHub Action, and a hosted or registry version.

## License

Apache 2.0, matching SkillSpector. See [LICENSE](LICENSE). Benchmark data (SkillTrustBench, CC BY-NC-SA 4.0) is not included in this repo; only case IDs and results are.

## One command

```
python3 scripts/guard.py scan <skill>     # prints VERDICT, SCORE, TODO, NEXT
python3 scripts/guard.py autofix          # mechanical fixes + rescan
python3 scripts/guard.py accept ID:file   # human-approved waiver
```
See SKILL.md for the exact steps an agent follows, and COMPARISON.md for how this stacks up.
