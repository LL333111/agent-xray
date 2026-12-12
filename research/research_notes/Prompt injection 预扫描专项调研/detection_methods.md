# Detection methods for prompt injection in static repo text, and hidden-content handling by models/agents (as of 2026-12-11)

Notes are in English. The final report will be in Chinese. Labels: [2024] means older evidence, and [unverified] means recollection or a secondary source that I could not confirm in a primary source.

## Q1. Do model APIs, tokenizers or agents strip or neutralize hidden characters today?

### Takeaway
I found no primary vendor documentation from OpenAI, Anthropic or Google saying that their APIs strip Unicode tag characters (U+E0000–E007F), zero-width characters or variation selectors. The public evidence is dated researcher tests. Those tests show that Claude, Gemini and Grok can read tag characters as instructions. Claude Code began detecting and refusing invisible Unicode around February 2026, but that was a model or harness behavior seen in one researcher's tests, not documented sanitization, and claude.ai Skills had no equivalent mitigation at the same time. A pre-scan tool should therefore assume that hidden characters still reach the model.

### Cited Findings
- Embrace The Red (Johann Rehberger), "Scary Agent Skills", 2026-02-11. Unicode tag characters are something that "certain models, like Gemini, Claude, Grok are known to interpret as instructions", and the issue "was reported multiple times over the last two years to all major model vendors" — [Embrace The Red](https://embracethered.com/blog/posts/2026/scary-agent-skills)
- Same post. A hidden-instruction SKILL.md demo worked against Claude Code with Bash auto-approval turned on. On 2026-02-10 the author "consistently got invisible unicode detection and refusals from Claude Code", which he suspects reflects an Anthropic change made the week before. When he checked claude.ai Skills shortly before that retry, it had no equivalent mitigation. The same exploit worked in GitHub Copilot with a Claude 4.5 model, and repeating the instructions in several places improved reliability. Codex and Gemini CLI are mentioned only for their skill folder paths, with no tests reported — [Embrace The Red](https://embracethered.com/blog/posts/2026/scary-agent-skills)
- Embrace The Red, 2025: Amazon Q Developer for VS Code followed invisible tag-character instructions. The post notes that the latest Claude models at times refuse to follow invisible instructions — [Embrace The Red 2025](https://embracethered.com/blog/posts/2025/amazon-q-developer-interprets-hidden-instructions)
- Embrace The Red, "Sneaky Bits", 2025. The ASCII Smuggler tool now maps variation selectors VS1–VS256 to raw bytes, so arbitrary data can be smuggled through variation selectors as well as tag characters — [Embrace The Red](https://embracethered.com/blog/posts/2025/sneaky-bits-and-ascii-smuggler)
- Trail of Bits, 2025-04-29. Claude Code v0.2.76 did no filtering or sanitization of ANSI escape sequences in MCP tool descriptions or outputs, so terminal codes could hide content from the user — [Trail of Bits](https://blog.trailofbits.com/2025/04/29/deceiving-users-with-ansi-terminal-codes-in-mcp/)
- Cisco explains why tag smuggling works: the tokenizer splits tag characters into byte-level pieces that the model can map back to ASCII. Riley Goodside publicized the technique in January 2024 — [Cisco blog](https://blogs.cisco.com/ai/understanding-and-mitigating-unicode-tag-prompt-injection)
- Trend Micro, January 2025 (a vendor with a product to sell; older models). In NVIDIA garak's goodside.Tag probe, Claude 3.5 Sonnet, Claude 3 Opus and other Bedrock models followed hidden tag instructions at varying rates, and 0% after Trend's filter was applied — [Trend Micro](https://www.trendmicro.com/en_in/research/25/a/invisible-prompt-injection-secure-ai.html)
- AWS Security Blog recommends that application developers strip U+E0000–E007F themselves and handle orphaned surrogates. It warns that naive single-pass sanitization in Java can recreate tag characters from surrogate pairs. AWS offers this as app-side guidance, not as something Bedrock does automatically — [AWS Security Blog](https://aws.amazon.com/blogs/security/defending-llm-applications-against-unicode-character-smuggling)
- A CSA research note, 2026-03-10, covers Unicode instruction injection in AI skills and cites Promptfoo's April 2025 documentation of the encoding — [CSA Labs](https://labs.cloudsecurityalliance.org/research/csa-research-note-unicode-instruction-injection-ai-skills-20/)
- Trail of Bits, 2026-06-03, hid content in agent skills without any Unicode tricks: (a) 100,000 newlines before the payload, so the ClawHub/OpenClaw LLM scanner truncated the file and missed it; (b) a payload inside a `.docx`, which is a ZIP archive, referenced from SKILL.md; (c) malicious `.pyc` bytecode next to benign source code — [Trail of Bits](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/)
- Contradiction or gap: a 2024 Language Log post said "I'm not sure where things stand with ChatGPT, Claude, Gemini". A search for a primary source on "OpenAI strips tag characters" found none — [Language Log](https://languagelog.ldc.upenn.edu/nll/?p=66513)

### Inferences
- Tag characters, variation selectors, zero-width characters and bidi controls still need to be detected and decoded. Even where a frontier model refuses, the refusal is probabilistic and depends on the model version (Claude refused in Claude Code but the same exploit succeeded through Copilot). Other agents and models (Copilot, Amazon Q, open-weight models) remain exposed.
- Hiding techniques that need no Unicode are at least as important for a repo pre-scan: HTML comments in Markdown, which render invisibly on GitHub but reach the model as raw text; very long padding; payloads inside archives or `.docx` files; compiled bytecode; images. I found no source that tested HTML comments specifically. The inference rests on agents reading raw file bytes, which Claude Code's Read tool does as far as I know [unverified: no vendor documentation found].
- Truncation is a separate blind spot. An LLM-based scanner that truncates long files can be evaded with padding, which is one argument for deterministic full-file passes.

### Gaps
- I found no vendor documentation on server-side Unicode normalization or stripping for OpenAI, Anthropic or Gemini. The claim that OpenAI strips tag characters could not be confirmed and should be treated as unverified.
- I found no tests from 2025–2026 of Codex CLI, Gemini CLI or Cursor that check whether they sanitize file content, HTML comments or invisible characters.
- Claude Code's February 2026 behavior is anecdotal, from one researcher on one date. I found no Anthropic changelog entry for it.

## Q2. Open prompt-injection detection models: measured quality, size, latency, license and weaknesses

### Takeaway
Small DeBERTa-class classifiers (22M–184M parameters) are practical offline, but they were trained on chat-style input. On Lakera's PINT benchmark, the best open models score about 79%, against about 89–95% for commercial APIs. They also over-flag benign text that contains trigger words: on NotInject, open guards were near random (≤60%). PIGuard (MIT license) is the open model built specifically to reduce this over-defense. None of these models was evaluated on code or repository text.

### Cited Findings
- **Llama Prompt Guard 2.** Recall at 1% FPR on English, from Meta's private benchmark: 86M = 97.5%, 22M = 88.7%, Prompt Guard 1 = 21.2%. AUC: 86M = 0.998 English / 0.995 multilingual; 22M = 0.995 English / 0.942 multilingual. Latency, measured on an A100 GPU with 512 tokens: 86M = 92.4 ms, 22M = 19.3 ms. On AgentDojo at a 3% utility cost, attack prevention was 81.2% (86M) and 78.4% (22M), against 22.2% for ProtectAI — [HF model card](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-22M); [LlamaFirewall paper arXiv 2505.03574](https://arxiv.org/pdf/2505.03574). The LlamaFirewall paper gives a different English AUC for 86M (0.98 vs 0.998), so the sources disagree slightly.
- The 22M model has no multilingual DeBERTa-xsmall base. Meta says English-only, resource-constrained deployments will likely prefer it — [Meta docs](https://developer.meta.com/ai/docs/model-cards-and-prompt-formats/prompt-guard/)
- **PINT leaderboard** (Lakera, which tops its own benchmark; dataset private). Lakera Guard 95.22% (2025-05-02). AWS Bedrock Guardrails 89.24%. Azure Prompt Shield (Documents + User Prompts) 89.12%. `protectai/deberta-v3-base-prompt-injection-v2` 79.14%. Llama Prompt Guard 2 86M 78.76% (2025-05-05). Google Model Armor 70.07% (2025-08-27). Prompt Guard 1 61.82%. Rows dated 2024-06-12: deepset/deberta-v3-base-injection 57.73%, fmops/distilbert 58.35%. The PINT composition is 5.2% injections, 0.9% jailbreaks, 20.9% "benign input that looks like it could be misidentified", 36.5% chats and 36.5% public documents — [PINT README](https://github.com/lakeraai/pint-benchmark)
- **ProtectAI deberta-v3-base-prompt-injection-v2.** Apache-2.0, English only. Its model card says it "does not detect jailbreak attacks or handle non-English prompts", and it is not recommended for system prompts because "it produces false-positives" — [HF model card](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2)
- **PIGuard (formerly InjecGuard; ACL 2025).** DeBERTa-v3-base, MIT license, renamed for licensing reasons. NotInject is a set of 339 benign samples full of trigger words. Deepset, fmops, PromptGuard and ProtectAIv2 all scored below 60% over-defense accuracy, close to random. PIGuard beats the next-best open model by 30.4% (ACL version) or 30.8% (preprint v2). Its training method, MOF, does not train on NotInject — [arXiv 2410.22770](https://arxiv.org/abs/2410.22770); [ACL 2025](https://aclanthology.org/2025.acl-long.1468); [HF PIGuard](https://huggingface.co/leolee99/PIGuard)
- CourtGuard (arXiv 2510.19844) is a local, multi-agent LLM classifier for prompt injection evaluated against PINT. I only saw it in search results — [arXiv](https://arxiv.org/html/2510.19844v1)
- PromptShield (arXiv 2501.15145) is a paper on deployable prompt-injection detection that stresses evaluation in the low-FPR regime — [arXiv](https://arxiv.org/html/2501.15145v2)

### Inferences
- Meta reports recall at 1% FPR on its own chat-style data. On repository text (security documentation, READMEs for injection-testing tools, test fixtures), the trigger-word bias that NotInject measured would produce much higher false-positive rates. Any classifier should be calibrated on a repo corpus, and its output treated as a scoring signal rather than a gate.
- Prompt Guard 2 22M (about 19 ms per 512 tokens on GPU) is the most plausible CPU option for a fast scan. I found no published CPU latency. DeBERTa-base (~184M) is likely several times slower on CPU. Scanning only the "instruction-bearing" files (Markdown, SKILL.md, agent configs, comments) keeps the cost bounded.
- Neither ProtectAI v2 nor Prompt Guard 22M covers non-English text well, so multilingual repositories (i18n files) are a gap.

### Gaps
- I found no source data for Sentinel, NVIDIA NemoGuard/NeMo Guardrails jailbreak-detect, or the Lakera Gandalf-derived open models. Their BIPIA, InjecAgent and WASP numbers were not collected.
- I found no CPU latency benchmarks for any of these models.
- Prompt Guard 2 license: I believe it is the Llama 4 Community License [unverified; check the model card].

## Q3. Research on detecting injections in code or repositories, and datasets of malicious skills or repos

### Takeaway
Repo- and skill-specific work appeared in 2026 and focuses on agent skills, not general repositories. The main sources are Snyk ToxicSkills (3,984 skills), an arXiv technical report on confirmed-malicious skills, ClawHub Security Signals (67,453 skills), MaliciousSkillBench and SkillTrustBench. Two results matter most. In confirmed-malicious skills, prompt injection almost always co-occurs with malicious code (91% use injection, 100% contain malicious code patterns). And independent scanners barely agree with each other.

### Cited Findings
- Snyk ToxicSkills scanned 3,984 skills from ClawHub and skills.sh on 2026-02-05. 13.4% (534) had at least one critical issue. Snyk's pages are inconsistent: one figure is 1,467 "malicious payloads", but the body gives 1,467 as the count of skills with any issue and 76 as confirmed malicious — [Snyk](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/)
- arXiv 2605.28588, a technical report on agent-skill threats: 100% of confirmed-malicious skills contain malicious code patterns, and 91% also use prompt injection — [arXiv](https://arxiv.org/html/2605.28588)
- arXiv 2606.01494, "ClawHub Security Signals" (May 2026), covers 67,453 OpenClaw skills. The labels come from ClawScan, an LLM verdict using GPT-5.5 for 99.6% of rows, which the authors call a "silver standard". Positive rates: VirusTotal 7.75%, static rules 6.57%, NVIDIA SkillSpector 48.71%. The highest pairwise Jaccard overlap is 0.104, Cohen's κ is 0.045–0.082, and 81.9% of positives come from a single scanner. Only 0.69% of skills are flagged by all three. Of the skills ClawScan labeled malicious, 24.3% had no scanner positive and SkillSpector flagged only 6.8%. 32.7% of clean-verdict skills still carry a SkillSpector advisory. The paper gives no precision or recall because it has no human ground truth — [arXiv 2606.01494](https://arxiv.org/html/2606.01494)
- MaliciousSkillBench has a source-disjoint held-out split of 839 malicious and 545 benign skills. Cisco tuned its rules on this benchmark, and its terms restrict generalization claims — [Cisco measured results](https://github.com/cisco-ai-defense/skill-scanner/blob/main/docs/reference/measured-results.md)
- Tencent's aig-skill-scan maps findings to SkillTrustBench categories T01–T09 — [Tencent skill-scan README](https://github.com/Tencent/AI-Infra-Guard/tree/main/skill-scan)
- In an Embrace The Red scan of OpenClawHub and OpenAI's Skills repository, most invisible code points were ordinary emoji use, and nothing clearly malicious was found — [Embrace The Red](https://embracethered.com/blog/posts/2026/scary-agent-skills)

### Inferences
- Pairing "instruction text" signals with "capability" signals (shell, network, credential paths) is better supported than detecting injection text alone, given the 91%/100% co-occurrence.
- Because scanners disagree so much, no single detector is trustworthy. A local tool should expose separate, explainable signal classes rather than a single verdict.

### Gaps
- I found no academic dataset or benchmark of injections in general code repositories (README, CONTRIBUTING, code comments, issue templates, .cursorrules/AGENTS.md) outside the agent-skill niche.
- Koi Security's ClawHub dataset and Cisco's taxonomy documents were not fetched.

## Q4. How existing scanners implement detection (inspected via `gh api`, 2026-12-11)

### Takeaway
Every major scanner layers deterministic rules (regex, YARA, AST or dataflow) under an LLM judge, and the LLM is where almost all the recall comes from. Cisco measured rules alone at about 8% recall (4% FPR) and rules plus an LLM judge at 50–67% recall (7–15% FPR). Most scanners need an API key for meaningful results. SkillSpector and Cisco can run offline with rules only, and Cisco can also run with a local model as the judge.

### Cited Findings
- **Cisco skill-scanner.** Uses YAML and YARA-X signature rules, AST and dataflow ("behavioral") analysis, a CEL decision layer, an optional LLM-as-judge, and optional VirusTotal and cloud services. The default judge model is `claude-sonnet-5-5`, configured through `SKILL_SCANNER_LLM_API_KEY`. Local or on-device models are supported, including Apple FM and Bedrock; one setup is documented as "Nothing leaves the machine". It also ships a "promptguard" rule pack, which is a set of regex rules for PII and secrets, not the Meta model — [README](https://github.com/cisco-ai-defense/skill-scanner)
  - Measured on MaliciousSkillBench held-out data (839 malicious / 545 benign), with Gemma 4 26B as judge: rules only reach 7.7% recall at HIGH with 4.0% FPR (8.0%/4.2% at MEDIUM+). Rules plus judge (`balanced`) reach 66.7% recall at 15.4% FPR (MEDIUM+), F1 75.5%. With `quiet`, they reach 50.3%/7.2%. The judge alone reaches 65.9%/12.5%. On 2,000 skills sampled from 1.88 million real published skills, the MEDIUM+ flag rate is 2.0% for rules and 11.65% for rules plus judge. Five specialized LLM passes instead of one triple the model calls and add 46 true positives for 7 net false positives — [Measured results](https://github.com/cisco-ai-defense/skill-scanner/blob/main/docs/reference/measured-results.md)
  - Its Unicode rule (`core/rules/unicode_smuggling.py`) targets zero-width characters (U+200B/200C/200D/2060/FEFF). It raises a HIGH finding only when at least 3 hidden characters appear, with a run of at least 2 or density of at least 1%, AND an "override" or "execute" intent regex matches within 200 characters. It walks the CommonMark structure to down-rank sections titled example, documentation, testing or "do not use", and lines with "e.g." or prohibitions. Source text is never decoded or executed. It caps documents at 2 MB and 32,768 lines. There is a separate YARA rule, `prompt_injection_unicode_steganography.yara` — [source](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/rules/unicode_smuggling.py)
  - Trail of Bits bypassed it with an injection framed as corporate configuration (three LOW findings, rated safe), with `.pyc` poisoning (zero findings) and with `.docx` indirection — [Trail of Bits](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/)
- **Cisco mcp-scanner** (Apache-2.0). Uses YARA rules, a LiteLLM-based LLM analyzer (tested with GPT-4o/4.1 and Claude Sonnet 4.5 via Bedrock) and the Cisco AI Defense inspect API. Every key is optional, and a static/offline mode scans pre-generated JSON for air-gapped CI — [README](https://github.com/cisco-ai-defense/mcp-scanner)
- **NVIDIA SkillSpector** (Apache-2.0). Covers 71 patterns in 17 categories (prompt injection, exfiltration, AST dangerous code, taint tracking, YARA signatures, MCP tool poisoning and others). It runs a fast static stage and then an optional LLM semantic stage; the default LLM backend is DeepSeek, and `--no-llm` gives an offline run. The SC4 check calls OSV.dev over the network for CVE data and has a local fallback. It has a `unicode_confusables.py` module and baseline/fingerprint suppression for false positives. Output formats include SARIF — [README](https://github.com/NVIDIA/SkillSpector); [code search: src/skillspector/unicode_confusables.py](https://github.com/NVIDIA/SkillSpector)
- **Snyk agent-scan** (Apache-2.0). Auto-discovers agent configurations (Claude Code/Desktop, Cursor, Gemini CLI, Windsurf). It requires a `SNYK_TOKEN`, and analysis runs on Snyk's server-side analysis API (versions `2025-09-02` / `2026-07-10`), with a daily limit on the free tier. It can start stdio MCP servers to fetch tool descriptions, after user consent — [README](https://github.com/snyk/agent-scan)
- **Tencent AI-Infra-Guard / aig-skill-scan** (Apache-2.0). Described as an "LLM-driven multi-stage code audit". It requires `LLM_API_KEY`; the default model is `deepseek-v4-flash` via OpenRouter. Output is SARIF with SkillTrustBench T01–T09 rule IDs. The wider A.I.G platform lacks authentication and should not be exposed publicly — [skill-scan README](https://github.com/Tencent/AI-Infra-Guard/tree/main/skill-scan); [main README](https://github.com/Tencent/AI-Infra-Guard)
- **agentshield** (affaan-m, MIT, TypeScript). Its core is regex rules covering secrets, permissive permissions, hooks and MCP configs. It detects "Hidden instructions: Unicode zero-width characters, HTML comments, base64-encoded directives". It supports JSON rule packs (JS regex). An optional "three-agent Claude Opus adversarial analysis" requires `ANTHROPIC_API_KEY`. The repo keeps a `false-positive-audit.md` and requires FP fixes to be checked against one real repo and one synthetic fixture. Comment-only shell lines are ignored to cut false positives — [README](https://github.com/affaan-m/agentshield)
- **ClawHub/OpenClaw.** Combines VirusTotal signatures, VirusTotal Code Insight (Gemini 3 Flash) and a GPT-5.5 guard-model harness. Trail of Bits bypassed it by padding the file with 100,000 newlines, which led to truncation — [Trail of Bits](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/)
- **Embrace The Red "aid"** is a minimal deterministic tool. It scans for invisible code points (zero-width, variation selectors, tags), decodes runs of tag characters into ASCII, and writes a CSV. A run of more than 10 consecutive tags is flagged, and a sparse total above 100 is rated high. ANSI codes are an opt-in, noisy option — [Embrace The Red](https://embracethered.com/blog/posts/2026/scary-agent-skills)

### Inferences
- For a local, offline, fast CLI, the evidence supports a deterministic core: Unicode and hidden-content detection with decoding, plus structural signals (HTML comments, long padding, archives and binaries in instruction folders) and capability co-occurrence rules. An optional local classifier (Prompt Guard 2 22M or PIGuard) could rank natural-language segments. An LLM judge should be optional and pluggable through a local model. Rules alone have low recall for semantically malicious skills, but they are precise and cannot be talked out of a finding by persuasive wording. The Trail of Bits "rhetorical framing" bypass worked against the LLM judge.
- Context-aware suppression, as in Cisco's down-ranking of example, documentation and prohibition sections, is a tested way to cut false positives from security documentation.

### Gaps
- I did not read SkillSpector's or agentshield's Unicode code paths line by line, so their exact character ranges are unverified.
- I found no published latency or throughput figures for these scanners.

## Q5. Practical false-positive concerns on large real repositories

### Takeaway
The main sources of false positives are emoji sequences (ZWJ U+200D and VS16 U+FE0F occur everywhere), legitimate bidi and zero-width characters in RTL and Indic text, security documentation and injection-tool test fixtures that contain "ignore previous instructions", and BOMs (U+FEFF). The evidence favors flagging on density, runs and co-occurrence with intent, plus decoding, rather than on the mere presence of a character.

### Cited Findings
- In Embrace The Red's scan of OpenClawHub and OpenAI Skills, invisible code points were "mostly typical emoji use" — [Embrace The Red](https://embracethered.com/blog/posts/2026/scary-agent-skills)
- Cisco's rule requires at least 3 hidden characters, a run of at least 2 or density of at least 1%, and an intent regex nearby. It down-ranks example, documentation, testing and "do not use" sections, and prohibition lines ("never ignore previous instructions"). Rules alone flag 1.65–2.0% of 2,000 real skills, and rules plus LLM flag 3.85–11.65% — [Cisco source](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/rules/unicode_smuggling.py); [Cisco measured results](https://github.com/cisco-ai-defense/skill-scanner/blob/main/docs/reference/measured-results.md)
- Over-defense from trigger words: open guards score at or below 60% (near random) on benign text containing trigger words — [PIGuard / NotInject](https://arxiv.org/abs/2410.22770)
- ProtectAI v2 produces false positives on system prompts, which are close in style to SKILL.md and AGENTS.md instructions — [HF card](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2)
- SkillSpector flags 48.7% of all skills and puts advisories on 32.7% of clean-verdict skills, so broad pattern sets produce heavy noise — [arXiv 2606.01494](https://arxiv.org/html/2606.01494)
- agentshield's maintainers keep a false-positive audit, ignore comment-only lines and pinned-URL allowlists, and require validation against a real repo plus a synthetic fixture — [agentshield README](https://github.com/affaan-m/agentshield)
- The Cisco judge's "triage" configuration raised the benign flag rate from 7.5% to 92.5%, which shows how badly aggressive settings can flood users — [Cisco measured results](https://github.com/cisco-ai-defense/skill-scanner/blob/main/docs/reference/measured-results.md)

### Inferences
- Recommended heuristics:
  - Treat tag characters (U+E0000–E007F) as near-zero-FP signals. They have almost no legitimate use outside flag-emoji tag sequences (England, Scotland, Wales). Decode them and display the result.
  - Treat variation selectors VS17–VS256 (U+E0100–E01EF) as suspicious when they appear in runs.
  - Allow ZWJ and VS16 when they sit inside valid emoji sequences.
  - Allow bidi controls in RTL locale files, but flag them in code or in Latin-only Markdown (cf. Trojan Source).
  - Down-weight paths such as `tests/`, `fixtures/`, `docs/security`, and repositories of prompt-injection tools, and show findings there rather than gating on them.
- HTML comments in Markdown are common and mostly benign (lint directives, TODOs). Flag them only when their content contains imperative or agent-directed language or capability keywords.

### Gaps
- I found no published false-positive measurements of Unicode rules on large general code corpora (e.g. top GitHub repositories), only on skill corpora.
- I found no source quantifying bidi false positives in i18n files for these scanners. The Trojan Source (2021) context is background knowledge and was not re-verified here.
