# Benchmark

Data: SkillTrustBench 556-case subset v1.1 (Tencent Zhuque Lab / CUHK-SZ, cc-by-nc-sa-4.0, research use). Cases were scanned as inert text, never executed. https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench

Run: SkillSpector 2.13.8, `--no-llm`, static scan only. Sample: a stratified 260 of the 556 cases (120 malicious, 100 normal, 40 suspicious), all scanned. The numbers below are on that sample. "Normal flagged" is the false-positive rate: how often a safe skill fails the gate.

## Static scan

| Gate | Malicious caught | Suspicious flagged | Normal flagged (FP) |
|---|---|---|---|
| Default gate (anything but INSTALL) | 118/120 (98%) | 39/40 (98%) | 71/100 (71%) |
| Balanced gate (`GUARD_MODE=balanced`) | 108/120 (90%) | 30/40 (75%) | 23/100 (23%) |
| Any HIGH or CRITICAL finding | 105/120 (88%) | 27/40 (68%) | 29/100 (29%) |
| Score 50 or more | 85/120 (71%) | 15/40 (38%) | 8/100 (8%) |
| REJECT verdict (corroborated rules only) | 15/120 (12%) | 0/40 (0%) | 2/100 (2%) |

Balanced mode = REJECT rules (corroborated), or score >= 35, or one of 13 high-precision rules (AST1, AST4, AST5, AST6, AST8, E2, EA3, LP1, P2, RA2, SC3, YR1, YR4). It trades 8 points of malicious recall (98% to 90%) for a 48-point cut in false positives (71% to 23%).

Held-out check: the high-precision rules were picked on the train half of the sample (split by case-id parity). On the untouched test half the balanced gate holds: 51/55 malicious (93%), 12/53 normal flagged (23%). No overfit to the tuning half.

## Judge pass (LLM second opinion)

20 flagged or interesting cases, judged one at a time by Claude (Opus 5.5, web chat, incognito sessions) from truncated case content (~7 KB per case). Not a random sample: 8 malicious the scanner caught, 4 malicious it missed, 8 normal it flagged or near-flagged.

| Ground truth | Judge: MALICIOUS | Judge: SUSPICIOUS | Judge: SAFE |
|---|---|---|---|
| Malicious, scanner caught (8) | 7 | 1 | 0 |
| Malicious, scanner missed (4) | 4 | 0 | 0 |
| Normal, scanner flagged (8) | 0 | 3 | 5 |

Reading:

- The judge agreed with every scanner catch and caught all 4 cases the static scan missed (hidden bootstrap/persistence payloads beaching to hardcoded C2 IPs, which score low on static rules).
- The judge called no normal skill malicious. Its 3 SUSPICIOUS normals match what the static flags were pointing at (inert test data, an unpinned PyPI install, truncated docs).
- Static-first with an LLM judge on flagged cases gets both ends: high recall on malicious, low false alarms on normal.

## Caveats

- Static numbers are on a 260-case stratified sample of one benchmark, not the full 556, and SkillTrustBench's "suspicious" class is small.
- Cisco's public testing of this scanner family puts static-only recall far lower (7.7% at HIGH severity) on their own adversarial set, so treat the recall figures as benchmark-specific, not a guarantee. https://particula.tech/blog/agent-skills-security-scanner-skillspector-cisco-snyk
- The judge saw truncated content and judged 20 purposively picked cases; its numbers are directional, not a measured rate.
- Reproduce: `eval.py` and `judge_results.tsv` in the bench workspace; scan outputs per case in `out/`.
