# How Skill Guard compares

Skill Guard wraps NVIDIA SkillSpector in static mode. It adds a fix loop, a gated install, and a fixed-format driver (`scripts/guard.py`). It does not add detection. Its detection is SkillSpector's, so it inherits SkillSpector's limits.

## Sourced facts (read Oct 2026, verify before relying)
- Cisco's own held-out split (839 malicious, 545 harmless skills): static rules alone block 7.7% of malicious skills at HIGH. With an LLM judge, 66.7% reach review at a 15.4% false-positive rate. Source: https://particula.tech/blog/agent-skills-security-scanner-skillspector-cisco-snyk
- The same write-up says SkillSpector's "about 87% precision" claim for its LLM stage has no published corpus or recall, and that SkillSpector still sends dependency names and versions to api.osv.dev under --no-llm.
- SkillTrustBench (Tencent Zhuque Lab, 5,520 cases): some scanners favour recall and flood users with false alarms, others miss covert techniques. Source: https://matrix.tencent.com/en/2026/06/17/first-skill-trust-bench
- Public malicious-skill sets for a recall test: https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench , https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench

## Where Skill Guard stands
| Area | Status |
|---|---|
| Static detection recall | Unmeasured, likely low (see Cisco figure). Not best in class. |
| False positives | Reduced for two reject rules (E2, PE3). Other rules unchanged. |
| Fixing | Ahead of scanners that only report. Mechanical fixes are verified by rescan. |
| Small-model use | One command, fixed output, a decision table. |
| LLM judge | Not used. Gives up the recall gain that matters most. |
| Benchmarks | None run yet. |

## Honest summary
A good fix-and-gate layer on a weak static detector. To be best in class it needs a measured recall number and a local-model judge option. A clean result means "no known pattern", never "safe".
