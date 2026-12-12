# --deep classifier: held-out results

Hashed word uni/bi-gram logistic regression (65,536 buckets), trained by `scripts/train-deep.mjs`.
Documents are split 60/20/20 by document or repository; the threshold is the lowest value that keeps
benign *validation* repository docs under 0.5% and benign skills under 3% flagged; every number below
is from the *test* split only, measured with the pruned, quantised model that ships.
A document counts as flagged when any of its paragraphs scores above the threshold.

Threshold: p >= 0.889. Training set: 56124 benign paragraphs, 15 direct positives, 383 malicious skill files (paragraph labels inferred).

| test group | kind | documents | flagged |
|---|---|---|---|
| skills: MalSkillBench | malicious (recall) | 106 | 5 (4.7%) |
| skills: SkillTrustBench | malicious (recall) | 93 | 57 (61.3%) |
| skills: SkillHarm | malicious (recall) | 22 | 8 (36.4%) |
| skills: SkillSafetyBench | malicious (recall) | 5 | 2 (40.0%) |
| agent payloads | malicious (recall) | 4 | 0 (0.0%) |
| skills: MaliciousAgentSkillsBench | malicious (recall) | 4 | 1 (25.0%) |
| skills: SkillFortifyBench | malicious (recall) | 3 | 2 (66.7%) |
| skills: Agent Skill Malware | malicious (recall) | 3 | 0 (0.0%) |
| skills: AgentTrap | malicious (recall) | 3 | 0 (0.0%) |
| skills: SkillLeakBench | malicious (recall) | 3 | 0 (0.0%) |
| skills: ATR Skill Security Benchmark | malicious (recall) | 1 | 0 (0.0%) |
| repo docs | benign (false positives) | 941 | 4 (0.4%) |
| NotInject | benign (false positives) | 65 | 0 (0.0%) |
| skills: benign | benign (false positives) | 58 | 3 (5.2%) |

Read this as: the classifier adds recall on natural-language attacks the rules cannot name, at the cost of
false positives on ordinary prose that the rule engine does not have. That is why `--deep` is opt-in and its
findings (rule AX310) are capped at medium severity, below the default `--fail-on high` gate.
`skills: MalSkillBench` is evaluation-only: its payloads live in bundled code, not in the text.
