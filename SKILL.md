---
name: skill-proof
description: Scan an agent skill for security problems, fix what can be fixed, and install it only after a clean result. Use before installing any third-party, downloaded or generated skill.
allowed-tools: Read, Edit, Write, Bash(python3 scripts/guard.py:*), Bash(skill-proof:*)
---

# Skill Proof

Follow these steps in order. Do not skip, reorder or improvise. Everything you need is printed by the tool.

## Hard rules

1. Never run, import or test code from the skill you are checking. Read it only.
2. Never install unless the last result says `VERDICT: INSTALL` and the user said yes to the diff.
3. Never write "safe". Say "no known pattern found" when the verdict is INSTALL.
4. Never fix a finding by adding a warning, a comment or a confirmation step. Delete or change the real line.
5. Do what the `NEXT:` line says. Nothing else.

## Steps

1. Run: `python3 scripts/guard.py scan <target>`
   `<target>` is a folder, a .zip, a Git URL, or a single SKILL.md file.
2. Read the line that starts with `VERDICT:`. Then do exactly this:

| VERDICT | Do this |
|---|---|
| INSTALL | Show the user the diff. Ask "Install this?". If yes, run the command on the `NEXT:` line. |
| FIX | Run `python3 scripts/guard.py autofix`. Read the new VERDICT and go back to this table. |
| REJECT | Show the user every `REASON:` line. Stop. Do not rewrite the skill. |
| REVIEW | Show the user every `REASON:` line. Ask which findings to waive. For each one they approve, run `python3 scripts/guard.py accept ID:file`. |
| INCOMPLETE | Tell the user the scan did not run, and why. Stop. Do not install. |
| STOP | Give the user `fix-plan.md` and the remaining `TODO:` lines. Stop. |

3. If autofix leaves `TODO:` lines, open `fix-plan.md`. For each TODO, in order, make the edit its playbook describes in `.guard-work/working/`. Then run `python3 scripts/guard.py recheck` and use the table again. There are at most 3 rounds.
4. To install: `python3 scripts/guard.py install <skills-destination>`. It refuses unless the last verdict is INSTALL and the files still match what was scanned.

## What you tell the user

Use exactly this shape, filled in from the result block:

```
Skill Proof: <VERDICT>
Score: <first> -> <last>
Changed: <one line per fix, from the diff>
Waived by you: <list, or none>
Note: static scan only, so this is not a guarantee.
```

## Facts

- Static scan only. The optional LLM pass is off. Never turn it on without the user's say-so.
- Dependency checks send package names and versions to osv.dev and pypi.org. Nothing else leaves the machine.
- Needs Python 3.12 or newer and `pip install -r requirements.txt`.
- Waivers never apply to REJECT rules.
