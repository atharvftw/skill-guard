# Benchmark (static scan, partial)

Data: SkillTrustBench 556-case subset v1.1 (Tencent Zhuque Lab / CUHK-SZ, cc-by-nc-sa-4.0, research use). Cases were scanned as inert text, never executed. https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench

Run: SkillSpector 2.13.8, `--no-llm`. 165 cases scanned so far: 106 normal, 55 malicious, 4 suspicious. The sample is not final and is skewed toward normal skills. The suspicious count is too small to read. Treat every number as provisional.

| Rule | Malicious caught | Normal flagged (false positives) |
|---|---|---|
| Any finding at all | 54/55 (98%) | 77/106 (73%) |
| Skill Guard gate (anything but INSTALL) | 54/55 (98%) | 76/106 (72%) |
| Any HIGH or CRITICAL finding | 47/55 (85%) | 30/106 (28%) |
| Score 50 or more | 37/55 (67%) | 8/106 (8%) |
| REJECT verdict (corroborated rules only) | 7/55 (13%) | 2/106 (2%) |

Reading: the scanner finds almost every malicious sample, but it also flags most normal skills, so its default gate is too noisy to trust alone. A score threshold cuts false positives to 8% at the cost of 1 in 3 malicious samples. A judge pass on the flagged cases is the way to get both. Not yet run.

Not measured: the LLM pass, the full 556 cases, and per-rule precision. Reproduce with `eval.py` logic in this note: label = ground_truth judgment, flagged = rule above.
