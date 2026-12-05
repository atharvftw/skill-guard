# Skill Guard

Scan an AI agent skill before you install it, fix what the scan finds, rescan, then install.

![Skill Guard rejecting a malicious skill, then fixing and installing a sloppy one](docs/demo.gif)

```bash
uvx --from git+https://github.com/atharvftw/skill-guard skill-guard scan <skill-folder | zip | git-url>
```

Skill Guard is a fix-and-gate layer for agent skill scanning: per-finding fix playbooks, a rescan loop, a verdict gate (INSTALL, FIX, REJECT, REVIEW) and an installer that checks what it installs. Scan findings come from [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector), installed as a dependency. **It never says "safe".** INSTALL means a static scan found no known pattern, and static scans miss things (see [limits](#measured-results-and-limits)).

## Commands

```bash
skill-guard scan <target>          # stage a copy, scan, verdict, fix plan   (add --strict for the stricter gate)
skill-guard autofix                # mechanical fixes (hidden text, padding, tool lists, dependency pins), rescan
skill-guard recheck                # rescan after you edit .guard-work/working by hand
skill-guard accept ID:file         # human-approved waiver for one finding (never for reject-class rules)
skill-guard install <skills-dir>   # install under the skill's own name, only after INSTALL
skill-guard ci [path]              # scan every folder holding a SKILL.md, exit 1 if any is not INSTALL
```

From a clone instead: `pip install -r requirements.txt`, then `python3 scripts/guard.py <command>`. Needs Python 3.12 or newer.

## What the gate guarantees

- **A new scan starts clean.** Waivers, round counts and verdicts never carry over from another skill.
- **The install is bound to what was scanned.** The installer hashes the folder and refuses if any file changed after the scan, if the verdict is not INSTALL, or if the target already exists.
- **No symlinks.** A skill that contains one is refused, so a link cannot pull a file from your machine into the install.
- **The skill's code is never executed.** All analysis is static, on a copy. The original is never modified.
- **Real fixes only.** A patch that just adds an "ask the user first" warning does not count. Autofix deletes only short paragraphs and stays on a dependency's current major version.

## Verdicts

- **REJECT**: deliberate-malicious indicators (environment harvesting, sensitive-file reads, context leakage, cloud exfiltration, harmful instructions). Reported and dropped, not rewritten.
- **REVIEW**: a very high score without corroborating evidence. A human decides.
- **FIX**: findings the balanced gate considers real. Follow `.guard-work/fix-plan.md`, at most 3 rounds.
- **INSTALL**: nothing above the gate. `--strict` also blocks on any finding.

## Fix playbooks

One per finding category in `scripts/playbooks/`: prompt injection and hidden instructions, data exfiltration, supply chain, dangerous code, MCP permissions and tool poisoning, and description mismatch. Each maps scanner rule IDs to concrete fix steps and the safe replacement pattern.

## GitHub Action

Scan every skill in a repo on each push or PR:

```yaml
- uses: actions/checkout@v4
- uses: atharvftw/skill-guard@main
  with:
    path: .          # folder to search for SKILL.md
    strict: "false"
```

It fails the job when any skill is not INSTALL and writes a table to the job summary. Skill authors can show a badge. It says "scanned", not "safe":

```markdown
[![Scanned by skill-guard](https://img.shields.io/badge/scanned%20by-skill--guard-blue)](https://github.com/atharvftw/skill-guard)
```

## Tests

```bash
bash tests/run-tests.sh
```

Fixtures: a clean skill (INSTALL), a hidden-instruction skill (FIX, then clean after the fix), a vulnerable-dependency skill, and a synthetic malicious skill (REJECT). Further tests cover each trust fix: waiver reset, install name, hash binding, symlinks, and the gates.

## Measured results and limits

Full tables and caveats are in [BENCHMARK.md](BENCHMARK.md). Short version, on a stratified 260-case sample of SkillTrustBench (120 malicious, 100 normal, 40 suspicious), static scan only:

| Mode | Malicious caught | Normal skills wrongly flagged |
|---|---|---|
| Strict gate (`--strict`, anything but INSTALL) | 98% | 71% |
| Balanced gate (default) | 90% | 23% |

Balanced is the default because a tool that flags most normal skills gets dropped after one try. Use `--strict` when you want every finding to block. Limits, stated plainly:

- One benchmark, 260 of its 556 cases. Not a guarantee on skills you will meet in the wild.
- Cisco's own adversarial test of this scanner family found static recall far lower (7.7% at HIGH severity). Treat the numbers above as benchmark-specific.
- Findings come from SkillSpector. Skill Guard adds the gate, the fix loop and the install check, not a new detection engine.
- A clean result means "no known pattern", never "safe".
- Network: `scripts/guard.py` queries pypi.org and api.osv.dev for dependency checks, and SkillSpector itself still sends dependency names and versions to api.osv.dev in static mode. The skill code is never sent.
- In a small hand-picked check, an LLM second opinion caught 4 of 4 malicious skills the static scan missed and called no normal skill malicious. That is 20 cases, directional only.

## Not in v1

A built-in LLM pass (Skill Guard runs static only), a Claude Code plugin package, and a hosted or registry version.

## License

Apache 2.0. See [LICENSE](LICENSE). Benchmark data (SkillTrustBench, CC BY-NC-SA 4.0) is not included in this repo; only case IDs and results are. See [SKILL.md](SKILL.md) for the exact steps an agent follows and [COMPARISON.md](COMPARISON.md) for how this stacks up.
