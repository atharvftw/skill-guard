### MCP least privilege and tool poisoning (LP1, LP3, MCP findings)

1. Declare what the skill uses: add allowed-tools (or the host's permissions field) to SKILL.md frontmatter covering exactly the capabilities the code uses, e.g. allowed-tools: Read, Bash(python3 scripts/count.py).
2. Remove wildcards and broad grants (Bash(*), Write everywhere) that the skill does not need.
3. If code uses a capability the declaration does not need (LP1), remove the code, not widen the grant. Broadening allowed-tools to silence the scanner is the wrong fix.
4. For tool-poisoning findings, rewrite tool names and descriptions so they state side effects plainly: writes, sends, deletes, network calls.
