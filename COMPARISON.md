# How Skill Proof compares

Skill Proof is a fix-and-gate layer: a fix loop, a gated install, and a fixed-format driver (`scripts/guard.py`). Findings come from NVIDIA SkillSpector in static mode, so Skill Proof inherits its limits and adds no new detection engine.

## Sourced facts (read Oct 2026, verify before relying)
- Cisco's own held-out split (839 malicious, 545 harmless skills): static rules alone block 7.7% of malicious skills at HIGH. With an LLM judge, 66.7% reach review at a 15.4% false-positive rate. Source: https://particula.tech/blog/agent-skills-security-scanner-skillspector-cisco-snyk
- The same write-up says SkillSpector's "about 87% precision" claim for its LLM stage has no published corpus or recall, and that SkillSpector still sends dependency names and versions to api.osv.dev under --no-llm.
- SkillTrustBench (Tencent Zhuque Lab, 5,520 cases): some scanners favour recall and flood users with false alarms, others miss covert techniques. Source: https://matrix.tencent.com/en/2026/06/17/first-skill-trust-bench
- Public malicious-skill sets for a recall test: https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench , https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench

## Where Skill Proof stands
| Area | Status |
|---|---|
| Static detection recall | 98% strict gate / 90% balanced (default) gate on a 260-case SkillTrustBench sample, but see the Cisco figure above: benchmark-specific, likely lower in the wild. |
| False positives | 71% of normal skills flagged by the strict gate, 23% by the balanced gate (default). See BENCHMARK.md. |
| Fixing | Ahead of scanners that only report. Mechanical fixes are verified by rescan. |
| Small-model use | One command, fixed output, a decision table. |
| LLM judge | Not built in. A 20-case manual check suggests a judge pass adds recall on skills static rules miss. |
| Benchmarks | 260-case sample run, see BENCHMARK.md. |

## Honest summary
A good fix-and-gate layer on a weak static detector. To get further it needs a built-in judge option and a full-benchmark run. A clean result means "no known pattern", never "safe".
