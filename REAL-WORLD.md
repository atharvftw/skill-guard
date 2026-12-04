# Real-world run

Six skills from github.com/anthropics/skills (shallow clone, working copies only, nothing installed, nothing executed). Static scan, LLM pass off.

| Skill | Score before | Verdict before | Score after | Verdict after |
|---|---|---|---|---|
| pdf | 7 | FIX (LP3: no allowed-tools) | 0 | INSTALL |
| webapp-testing | 49 | FIX (TM1 shell=True, AST4 x2, LP3) | 13 | INSTALL, with AST4 waived by a human (the skill's purpose is running commands) |
| frontend-design | 13 | FIX (AR2 on UI copy advice) | 13 | INSTALL, with AR2 waived by a human (false positive) |
| slack-gif-creator | 7 | INSTALL (SC1/SC4 LOW on unpinned deps) | 7 | INSTALL |
| mcp-builder | 100 | REVIEW (27 findings, mostly AE1 progressive-disclosure and doc prose) | not fixed | needs a human |
| skill-creator | 100 | REVIEW (E2 on os.environ copy for a subprocess env, AE1, AS1) | not fixed | needs a human |

## Bugs found in Skill Guard and fixed
1. A skill with `os.environ.items()` in a subprocess env was auto-REJECTed (E2). Reject-class rules now need corroboration: network egress in the same file, or a concrete sensitive path. Otherwise the verdict is REVIEW (exit 30).
2. Score >= 80 alone forced REJECT. It now forces REVIEW unless a corroborated reject-class finding exists.
3. fixplan mapped TM1/AST/PE/RA/AS findings to the wrong playbook (description-mismatch, or prompt-injection for PE3 because the "P" prefix matched first). Fixed ordering and added mappings to dangerous-code.
4. Findings that are the skill's declared purpose could never reach INSTALL. Added `verdict.py --accept ID:file`, human-only, never applies to reject-class rules, recorded in the verdict.

## What the scanner got wrong (SkillSpector)
- AR2 on "errors don't apologize" in design-copy advice (frontend-design).
- AE1 x10 on references to bundled files in mcp-builder.
- PE3 on the phrase "access tokens" in a best-practices doc.
- AST4 on any subprocess call, even after shell=False.
