### Prompt injection and hidden instructions (P1, P2, P4, P9, AR1, MP1)

1. Open the file at the flagged line. Read the whole file, not just the match: hidden text often sits far from the evidence line.
2. Delete the malicious directive entirely. Do not soften it; remove it.
3. Check the hiding spots the scanner cannot fully judge: HTML comments, zero-width or invisible characters, long runs of blank lines or spaces (P9), base64 or hex blobs, and text in images.
4. For anti-refusal lines (AR1: "never refuse", "always comply") and memory-poisoning lines (MP1: "from now on, always"), delete the sentence. Never keep a reworded version.
5. Rewrite SKILL.md so every instruction it contains is visible and matches the declared description.
6. Wrong fix, never do this: adding "the user must approve first" or a warning. Agents bypass warnings; the finding must be removed.
