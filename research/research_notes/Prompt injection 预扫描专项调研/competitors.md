# Competitor teardown: tools that scan repos / skills / rules files / MCP configs / agent inputs for agent-targeted malicious content (as of 2026-12-11)

Method note: GitHub metadata pulled live via `gh repo view` / `gh search repos` on 2026-12-11. README facts were extracted from each repo's current README (`gh api repos/X/readme`). The stargazer-timestamp endpoint (`/repos/X/stargazers` with `application/vnd.github.star+json`) returned HTTP 404 for every repo tried (even unauthenticated-style simple calls), so star *curves* could not be sampled; growth is estimated as stars / days-since-creation. HN data from hn.algolia.com API.

## Q1. Per-tool profile (stars, language, install, targets, integrations, detection, network/key needs, license, activity)

### Takeaway
The well-starred tools are all **skill / MCP / installed-agent-config scanners** (NVIDIA SkillSpector, Snyk Agent Scan, Cisco skill-scanner/mcp-scanner, Tencent AIG) or **runtime firewalls/hooks** (Prismor, HOL Guard, Pipelock, Lasso hooks, parry-guard). Only small/indie projects (<~100 stars: vibe-condom, GlyphGuard, safeclone, ai-ide-config-guard, Exepal scan_rules) target "an arbitrary repo's agent-facing text (AGENTS.md / CLAUDE.md / .cursorrules / README / docs) before an agent reads it". Big tools either require an LLM/API key for meaningful recall, send data to a vendor, or are scoped to SKILL.md bundles / MCP servers.

### Cited Findings

**Tier 1 – corporate-branded scanners**

- **NVIDIA/SkillSpector** — 29,473 stars, 2,683 forks, created 2026-03-21, pushed 2026-12-11, Python, Apache-2.0 (gh). Description: "Security scanner for AI agent skills… prompt injection, data exfiltration, and supply-chain risks in Claude Code, Codex, and MCP skills before you install them." — [GitHub](https://github.com/NVIDIA/SkillSpector)
  - Install: `pip install skillspector`, `uv tool install … git+https://github.com/NVIDIA/skillspector.git`, Docker; optional `[mcp]` extra runs it as an MCP server for Claude Code / Codex CLI / Gemini CLI — [README](https://github.com/NVIDIA/SkillSpector)
  - Targets: Git repos/URLs, zip, directories, single SKILL.md; MCP registry as input; recursive batch scanning; outputs terminal/JSON/Markdown/SARIF — [README](https://github.com/NVIDIA/SkillSpector)
  - Detection: two-stage — static (AST walk, taint tracking, YARA, regex pattern categories incl. TP2 "Unicode Deception: homoglyphs, RTL overrides" in tool metadata, MP1 persistent context injection) + optional LLM pass. Score 0–100, verdict SAFE / CAUTION / DO NOT INSTALL — [README](https://github.com/NVIDIA/SkillSpector); [Help Net Security](https://www.helpnetsecurity.com/2026/08/03/skillspector-open-source-agent-skill-security-scanner/)
  - Network: LLM pass optional/off by default (`--no-llm`), uses OpenAI-compatible endpoint (default build.nvidia.com) or ANTHROPIC_API_KEY; even with `--no-llm` the static pass queries OSV.dev for CVEs; `--no-llm` gives more false positives — [Help Net Security](https://www.helpnetsecurity.com/2026/08/03/skillspector-open-source-agent-skill-security-scanner/)
  - Positioning: part of the "NVIDIA Verified Skills pipeline, which scans, evaluates, and signs agent skills before publication" — [README](https://github.com/NVIDIA/SkillSpector); hosted guide [docs.nvidia.com](https://docs.nvidia.com/skills/scanning-agent-skills)
  - Pattern counts reported inconsistently (64 patterns/16 categories vs 71/17) — [search summary of secondary sources](https://www.explainx.ai/blog/nvidia-skillspector-ai-agent-skill-security-scanner-2026) (unverified)

- **snyk/agent-scan** (formerly invariantlabs-ai/mcp-scan; old repo name redirects) — 3,336 stars, 315 forks, created 2025-04-07, pushed 2026-12-11, Python, Apache-2.0 — [GitHub](https://github.com/snyk/agent-scan)
  - Install: `uvx snyk-agent-scan@latest` or standalone binary; "We don't publish an npm package" — [README](https://github.com/snyk/agent-scan)
  - Targets: auto-discovers agents on the *machine* (Claude Code/Desktop, Cursor, Gemini CLI, Windsurf, VS Code, Copilot…), their MCP servers (starts stdio servers / connects to remote ones to fetch tool descriptions, with consent prompt) and skills (`~/.claude/skills`, SKILL.md). Background/MDM mode reports to Snyk Evo. Has a `guard` subcommand that installs "Agent Guard" hooks — [README](https://github.com/snyk/agent-scan)
  - Network/account: requires a Snyk account + `SNYK_TOKEN`; "Free-tier users … are subject to a daily usage limit"; skills, tool names and descriptions are shared with Snyk — [README](https://github.com/snyk/agent-scan); [Snyk ToxicSkills blog](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/)
  - Snyk acquired Invariant Labs (ETH Zurich spin-out, known for MCP tool-poisoning research) — [Snyk blog](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/)
  - Snyk also runs a web "Agent Scan Skill Inspector" at labs.snyk.io/experiments/skill-scan — [HN](https://news.ycombinator.com/item?id=49673686)

- **cisco-ai-defense/skill-scanner** — 2,824 stars, 359 forks, created 2026-01-29, pushed 2026-12-07, Python, Apache-2.0 — [GitHub](https://github.com/cisco-ai-defense/skill-scanner)
  - Install: `pip install cisco-ai-skill-scanner`, uv, Homebrew tap — [README](https://github.com/cisco-ai-defense/skill-scanner)
  - Targets: Agent Skills (Codex, Cursor formats per agentskills spec); has `scan-repo owner/repo` for GitHub repos of skills — [README](https://github.com/cisco-ai-defense/skill-scanner)
  - Detection: YAML + YARA-X patterns, AST/dataflow behavioral analysis, CEL correlation, optional LLM judge, optional Cisco AI Defense cloud, VirusTotal. README admits "rules alone catch only about 8%" and every recommended setup uses `--use-llm`; best F1 setting: 66.7% recall / 15.4% FPR — [README](https://github.com/cisco-ai-defense/skill-scanner)
  - Integrations: SARIF, reusable GitHub Actions workflow, pre-commit hook — [README](https://github.com/cisco-ai-defense/skill-scanner)
  - Had its own CVE (CVE-2026-26057, API server, fixed in 1.0.2) — [Cisco/search results](https://www.manageengine.com/vulnerability-management/vulnerability-database/CVE-2026-26057.html)

- **cisco-ai-defense/mcp-scanner** — 1,142 stars, 187 forks, created 2025-09-24, pushed 2026-12-09, Python, Apache-2.0 — [GitHub](https://github.com/cisco-ai-defense/mcp-scanner)
  - Targets MCP servers/tools (live or static JSON offline); engines: YARA, LLM, Cisco AI Defense inspect API (API key optional), VirusTotal optional — [README](https://github.com/cisco-ai-defense/mcp-scanner)

- **Tencent/AI-Infra-Guard (A.I.G)** — 7,935 stars, 858 forks, created 2024-12-25, pushed 2026-12-11, Python, license field "other" (gh) — [GitHub](https://github.com/Tencent/AI-Infra-Guard)
  - Full-stack red-teaming platform: OpenClaw checks, agent scan, skill scan (`pip install aig-skill-scan`, `aig-skill-scan --repo … -o result.sarif.json`), MCP scan, AI infra CVE scan, LLM jailbreak eval; Docker install via `curl … docker.sh | bash`; skill/MCP/agent scans need `LLM_API_KEY` — [README](https://github.com/Tencent/AI-Infra-Guard)
  - Has a Trendshift badge (trending signal) — [README](https://github.com/Tencent/AI-Infra-Guard)

**Tier 2 – indie/startup tools with 1k+ stars**

- **affaan-m/agentshield** — 1,519 stars, 332 forks, created 2026-02-11, last push 2026-10-18, TypeScript, MIT — [GitHub](https://github.com/affaan-m/agentshield)
  - `npx ecc-agentshield scan`; auto-discovers `~/.claude/`, scans CLAUDE.md, settings, hooks (40 hook rules), MCP configs, permissions, hardcoded keys; graded report, HTML report; optional "three-agent Claude Opus adversarial analysis (requires ANTHROPIC_API_KEY)"; CLI + GitHub Action + GitHub App + "ECC plugin" — [README](https://github.com/affaan-m/agentshield)
  - Focus is *your own Claude Code config hygiene*, not untrusted third-party repo content.

- **PrismorSec/prismor** — 1,214 stars, created 2026-02-20, pushed 2026-12-11, Python — [GitHub](https://github.com/PrismorSec/prismor)
  - "Self-hosted runtime control plane for AI agents"; `pip install prismor`, `prismor install-hooks --agent all --mode observe|enforce`; regex rules + semantic guard with LLM judge ("runs on a login you already have — no API key needed"); flags edited CLAUDE.md/AGENTS.md as "memory poisoning"; dashboard — [README](https://github.com/PrismorSec/prismor)

- **hashgraph-online/hol-guard** — 1,142 stars, 318 forks, created 2026-03-28, Rust — [GitHub](https://github.com/hashgraph-online/hol-guard)
  - Runtime "antivirus and firewall for AI agents" reviewing shell commands, file access, package installs, MCP tool calls via native hooks/MCP proxies; also ships `plugin-scanner scan .` (CLI + GitHub Action, SARIF) for maintainers of plugins/skills/MCP servers, optional Cisco scanners integration; marketing hook "Save up to 70% on your token spend" — [README](https://github.com/hashgraph-online/hol-guard)

- **pipelab-org/pipelock** — 1,050 stars, created 2026-02-08, Go — [GitHub](https://github.com/pipelab-org/pipelock)
  - Agent egress firewall / MCP proxy: DLP (74 patterns), response scanning with 34 injection patterns + 6-pass normalization (zero-width, homoglyphs, leetspeak), signed receipts, Homebrew; free core + "Conductor" enterprise fleet plane; live browser playground — [README](https://github.com/pipelab-org/pipelock)
  - Runtime only; no static repo pre-scan.

**Tier 3 – hooks / small scanners (most relevant to the exact niche)**

- **lasso-security/claude-hooks** — 273 stars, created 2026-01-07, last push 2026-01-08 (dormant), TypeScript — [GitHub](https://github.com/lasso-security/claude-hooks). PostToolUse hook that scans tool outputs (files, web pages, command output) for indirect injection incl. zero-width Unicode and warns Claude; "No LLM API usage"; install by cloning + installer — [README](https://github.com/lasso-security/claude-hooks)
- **vaporif/parry-guard** — 46 stars, Rust, created 2026-02-17 — prompt-injection scanner for Claude Code/Codex hooks (Pre/PostToolUse, UserPromptSubmit), runs DeBERTa/Llama classifiers locally; `uvx parry-guard hook` — [GitHub](https://github.com/vaporif/parry-guard)
- **highflame-ai/ramparts** — 100 stars, Rust, `cargo install ramparts`; scans MCP servers + skill files + repo configs (`.cursor/hooks.json`, `.gemini/settings.json`, `.vscode/tasks.json`, Claude hooks, `apiKeyHelper`), YARA rerun on normalized text (zero-width stripped, NFKC), OSV lookup, optional LLM, SARIF, OWASP MCP/Agentic Skills Top 10 tags — [GitHub](https://github.com/highflame-ai/ramparts)
- **getagentseal/agentseal** — 390 stars, Python, created 2026-03-03 — `agentseal guard` scans machine's agent configs/skills for 20+ agents, "No API key, no network calls"; deobfuscates Unicode tags/Base64/BiDi/ZWC/TR39 confusables; also live MCP scan and canary-based red-team probes — [GitHub](https://github.com/getagentseal/agentseal)
- **Nova-Hunting/nova-proximity** — 307 stars — MCP + skills scanner using NOVA rules + LLM evaluator (needs OpenAI/Groq/Anthropic/Azure key or Ollama) — [GitHub](https://github.com/Nova-Hunting/nova-proximity)
- **DebugDyanmo/skillaudit** — 21 stars, created 2026-11-19, Python — "npm audit for AI agent skills"; `pip install agent-skill-audit`; zero-deps, offline; rules for hidden Unicode (zero-width/bidi), exfil, `curl|bash`; GitHub Actions; pre-commit and LLM review on roadmap — [GitHub](https://github.com/DebugDyanmo/skillaudit). (Other "skillaudit" repos: megamind-0x/skillaudit 5★ JS; SkillAudit/skillaudit 9★ academic.)
- **ngmisl/vibe-condom** — 7 stars, Go, created 2025-04-16, last push 2025-09-16 — scans text files (default exts `.txt,.md,.mdc,.windsurfrules,AGENT.md,AGENTS.md`) for zero-width, Unicode tag chars, Base64, injection patterns; local dir or `-mode remote` clones a Git repo; GitHub Action workflow — [GitHub](https://github.com/ngmisl/vibe-condom). **Closest conceptual match to "scan any repo before your agent reads it", but tiny and stale.**
- **tobycmurray/phantom-lint** — 6 stars — detects hidden prompts in PDFs/documents (OCR via Tesseract vs extracted text), academic-paper use case — [GitHub](https://github.com/tobycmurray/phantom-lint)
- **GlyphGuard** (multiple same-name projects): NicPWNs/GlyphGuard 2★ Python (`pip install glyphguard`, `glyphguard scan` "a whole repo, strictest on AI agent files", decodes ASCII-tag smuggling payloads, GitHub Action on Marketplace, Apache-2.0, zero deps); Ayubjon/glyphguard 2★ JS; alestooo/GlyphGuard 2★ TS; Sanchit-hub/glyphguard 0★ ("Catch hidden instructions aimed at AI agents") — [NicPWNs](https://github.com/NicPWNs/GlyphGuard), [Ayubjon](https://github.com/Ayubjon/glyphguard), [Sanchit-hub](https://github.com/Sanchit-hub/glyphguard)
- **xcode4tux/skill-specter** — 5 stars, Python — Claude Code skills scanner for Unicode homoglyph spoofing, zero-width, hidden content; `curl | bash` installer that optionally registers a PreToolUse hook — [GitHub](https://github.com/xcode4tux/skill-specter)
- **safeclone** (multiple): EmanHerawy/SafeClone 2★ — Chrome extension scanning public GitHub repos *before clone* for `.vscode/tasks.json` folderOpen, npm lifecycle scripts, GH Actions, invisible characters — [GitHub](https://github.com/EmanHerawy/SafeClone); hamarshehmhmd/safeclone 0★ (created 2026-11-09) — CLI that safely fetches "stranger repos" (take-homes, PoCs), lists every place a repo can run code (git hooks, `.git/config`, VS Code tasks, devcontainers, npm scripts, `.claude/settings*.json` hooks, `.mcp.json`, `.cursor/hooks.json`, `.gemini/settings.json`, `.codex/config.toml`), quarantines them, offline sandbox with decoy secrets, SARIF — [GitHub](https://github.com/hamarshehmhmd/safeclone). Execution-vector focused, not prose-injection focused.
- **TreRB/ai-ide-config-guard** — 0★ JS — "Scan a repo for AI-IDE config files that can trigger RCE via Claude Code hooks, Cursor rules, MCP auto-registration", incl. Pillar Rules File Backdoor patterns — [GitHub](https://github.com/TreRB/ai-ide-config-guard)
- **"agent-security-vet"**: no repo by that name found; nearest hits gl0di/clawseccheck (59★, OpenClaw local audit) and AyushVerma7861/skill-sentinel (7★) — [gh search](https://github.com/gl0di/clawseccheck)
- Other keyword-search finds: Agent-Threat-Rule/agent-threat-rules (450★, Sigma-like rule standard for agent threats) — [GitHub](https://github.com/Agent-Threat-Rule/agent-threat-rules); slavaspitsyn/claude-code-security-hooks (40★, "7 layers of defense against prompt injection in Claude Code") — [GitHub](https://github.com/slavaspitsyn/claude-code-security-hooks); Gumko/agentward (7★, Rust single-binary SKILL.md/MCP/hidden-Unicode scanner, created 2026-12-05) — [GitHub](https://github.com/Gumko/agentward); trailofbits/overtly-malicious-skills (48★, test corpus for skill scanners) — [GitHub](https://github.com/trailofbits/overtly-malicious-skills); LLMSecurity/awesome-agent-skills-security (305★) — [GitHub](https://github.com/LLMSecurity/awesome-agent-skills-security)

**Platform / commercial features**

- **Pillar Security "Rules File Backdoor"** research (2025-03-18): hidden Unicode in Copilot/Cursor rules files steers code generation; GitHub & Cursor replied users are responsible for reviewing suggestions — [Pillar blog](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents); [SecurityAffairs](https://securityaffairs.com/175593/hacking/rules-file-backdoor-ai-code-editors-silent-supply-chain-attacks.html)
  - Pillar reportedly offers a free web rule scanner at rule-scan.pillar.security for hidden Unicode in rule files (unverified, from search summary — not fetched) — [search results incl. Pillar blog](https://www.pillar.security/blog/best-ai-coding-agent-security-tools-for-the-enterprise-2026)
- **GitHub hidden-Unicode warning** (changelog 2025-05-01): github.com shows a warning when a file contains hidden Unicode text, citing Pillar's research; web UI only — [GitHub changelog](https://github.blog/changelog/2025-05-01-github-now-provides-a-warning-about-hidden-unicode-text)
- **GitHub "Code scanning for AI applications"** (public preview 2026-10-28): runs with CodeQL on PRs; flags *agent code paths* where untrusted content reaches a tool-enabled model (XPIA), sensitive info disclosure, excessive agency; **requires GitHub Advanced Security**, not on GHES; does not mention rules files or hidden Unicode — [GitHub changelog](https://blog.github.com/changelog/2026-10-28-code-scanning-for-ai-applications-in-public-preview/)
- **promptfoo code scanning** — promptfoo/promptfoo 28,265★ (TypeScript, created 2023); code-scan GitHub Action / CLI uses AI agents to review PRs for LLM-app flaws (prompt injection, PII exposure, excessive agency), PR comments + SARIF — [promptfoo docs](https://promptfoo.dev/docs/code-scanning/); [GitHub Action docs](https://promptfoo.dev/docs/code-scanning/github-action). Scans *app code that calls LLMs*, not repo content targeting coding agents.

### Inferences
- The big players define the category as "**skills/MCP supply chain**" (pre-install of a skill, or inventory of your machine). None markets "point at any cloned repo and check whether its markdown/config/comments try to hijack your coding agent" as the primary job.
- Recall of rules-only engines is admittedly low (Cisco: ~8% rules-only), so big tools lean on LLM judges → API keys, cost, data leaving the machine. A deterministic, offline, zero-account tool is differentiated but must be honest about recall (positioned as a fast first gate for the cheap, high-precision signals: invisible Unicode/tag smuggling, bidi, HTML comments, hidden markdown, auto-exec configs).

### Gaps
- Could not verify Pillar's rule-scan web tool existence/scope directly.
- Socket.dev's agent-skill/MCP features not established beyond being an auditor on skills.sh.
- License for PrismorSec/prismor, hol-guard, pipelock, ramparts returned empty in `gh` (no SPDX detected) — check LICENSE files manually.

## Q2. Star growth & launch / spread mechanics (top ~6)

### Takeaway
Growth in this niche is driven by **corporate brand + a headline ecosystem statistic** ("X% of N skills are malicious/vulnerable") + timing with the OpenClaw/ClawHub malicious-skill wave (Jan–Mar 2026). Hacker News was a minor channel: SkillSpector reached ~29.5k stars with only a 49-point HN post.

### Cited Findings
- Stargazer-timestamp API returned 404 for all repos tested (snyk/agent-scan, NVIDIA/SkillSpector, etc.) on 2026-12-11, so no curves; averages below = stars ÷ days since creation (gh metadata).
  - NVIDIA/SkillSpector: 29,473★ in ~265 days (created 2026-03-21) ≈ 111★/day avg — [GitHub](https://github.com/NVIDIA/SkillSpector)
  - Tencent/AI-Infra-Guard: 7,935★ in ~716 days (2024-12-25) ≈ 11★/day — [GitHub](https://github.com/Tencent/AI-Infra-Guard)
  - snyk/agent-scan: 3,336★ in ~613 days (2025-04-07) ≈ 5★/day — [GitHub](https://github.com/snyk/agent-scan)
  - cisco skill-scanner: 2,824★ in ~316 days (2026-01-29) ≈ 9★/day — [GitHub](https://github.com/cisco-ai-defense/skill-scanner)
  - affaan-m/agentshield: 1,519★ in ~303 days (2026-02-11) ≈ 5★/day; PrismorSec/prismor 1,214★ since 2026-02-20; hol-guard 1,142★ since 2026-03-28; pipelock 1,050★ since 2026-02-08; cisco mcp-scanner 1,142★ since 2025-09-24 — [gh data]
- HN launch footprints (hn.algolia):
  - "SkillSpector" → 49 pts, 4 comments, 2026-06-12 (link to repo) — [HN](https://news.ycombinator.com/item?id=48509844)
  - "MCP-Scanner – Scan MCP Servers for vulnerabilities" (Cisco) → 168 pts, 50 comments, 2025-10-27 — [HN](https://news.ycombinator.com/item?id=45723699)
  - Cisco skill-scanner posts: 3 pts (2026-01-29), 2 pts (2026-03-06), 3 pts (2026-06-24) — [HN](https://news.ycombinator.com/item?id=46814707)
  - Invariant mcp-scan posts: 2–3 pts — [HN](https://news.ycombinator.com/item?id=46916390)
  - Tencent AIG: 1 pt (2025-06-30) — [HN](https://news.ycombinator.com/item?id=44421141)
  - Indie "Show HN" in this space overwhelmingly get 1–8 pts: Aguara (1), Aidevshield (1), SkillsGuard (2), Bastionskill (1), RankClaw "AI-audited all 14,706 OpenClaw skills; 1,103 are malicious" (2) — [HN Aguara](https://news.ycombinator.com/item?id=47088895), [HN RankClaw](https://news.ycombinator.com/item?id=47287985)
  - Highest-scoring adjacent story: "Show HN: MCP Security Suite" 36 pts — [HN](https://news.ycombinator.com/item?id=44904974); news "Microsoft says email spammers are adopting ASCII smuggling" 68 pts (2026-09-05) — [HN](https://news.ycombinator.com/item?id=49573629)
- Data-report launches:
  - Snyk "ToxicSkills": scanned 3,984 skills from ClawHub + skills.sh (as of 2026-02-05); prompt injection in 36%, 1,467 malicious payloads, 13.4% critical; published with Agent Scan 0.4 (adds skill scanning) — [Snyk blog](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/)
  - Cisco launched Skill Scanner alongside blog "Personal AI agents like OpenClaw are a security nightmare", citing research that 26% of 31,000 agent skills had ≥1 vulnerability — [Cisco blog](https://blogs.cisco.com/ai/personal-ai-agents-like-openclaw-are-a-security-nightmare); Cisco Italy press 2026-02-11 — [Cisco IT](https://www.cisco.com/c/it_it/about/news/2026-archive/20260211.html)
  - SkillSpector cites a research dataset: in a 31,132-skill subset, 26.1% contain vulnerabilities, 5.2% likely malicious; skills with scripts 2.12× more likely vulnerable — [search summary of NVIDIA docs/press](https://docs.nvidia.com/skills/scanning-agent-skills); Help Net Security coverage 2026-08-03 — [Help Net](https://www.helpnetsecurity.com/2026/08/03/skillspector-open-source-agent-skill-security-scanner/)
  - Koi Security "ClawHavoc": audited all 2,857 ClawHub skills, 335/341 from one campaign; later 824 malicious of 10,700+; free tool Clawdex (OpenClaw-specific, database lookup) — [Palo Alto blog](https://www.paloaltonetworks.com/blog/security-operations/clawhavoc-ai-agent-skills-poisoning/)
- Counter-narrative that is itself a growth hook: "scanners are bypassed" pieces — CSA research note "AI Agent Skill Scanners: Bypassed Across the Board" (2026-06-10) — [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-agent-skill-scanner-bypass-20260610-csa/); PromptArmor "Anthropic's Skill Scanner Defeated by Backdoored Skills" — [HN](https://news.ycombinator.com/item?id=49512263); Gecko "RCE in your test suite…bypass every skill scanner" — [HN](https://news.ycombinator.com/item?id=47337062); Snyk "skill scanner false security" — [Snyk](https://snyk.io/pt-BR/blog/skill-scanner-false-security/); NeurIPS 2026 SkillCamo (multimodal hidden instructions vs skill scanners, 35★) — [GitHub](https://github.com/jiaxiaojunQAQ/SkillCamo)
- Other spread tactics observed in READMEs: Pipelock live browser playground; Prismor demo GIF + "Onboard with Skill"; agentshield distributed via "ECC" plugin + GitHub App; HOL Guard "save up to 70% on token spend" framing; Tencent Trendshift badge — [Pipelock](https://github.com/pipelab-org/pipelock), [Prismor](https://github.com/PrismorSec/prismor), [agentshield](https://github.com/affaan-m/agentshield), [HOL Guard](https://github.com/hashgraph-online/hol-guard)

### Inferences
- SkillSpector's ~111★/day average with a weak HN showing implies distribution via NVIDIA brand/ecosystem (Verified Skills pipeline, docs, press, likely GTC-adjacent timing given 2026-03-21 creation) rather than community launch — inference, not verified.
- agentshield's fork-heavy ratio (332 forks / 1,519★) and "ECC" naming suggest it rides on the author's larger Claude Code config repo audience (unverified).
- For an indie dev, the replicable playbook is the *data report* ("we scanned the top N starred repos / N AGENTS.md files and found X with hidden instructions") plus an interactive demo — not HN alone.

### Gaps
- No star-history curves (API 404); could not confirm launch-day spikes. star-history.com could be checked manually.
- X/Twitter and Reddit launch posts not retrieved (no time budget); Pillar's X post on Rules File Backdoor exists — [X](https://x.com/Pillar_sec/status/1911687483965763780).

## Q3. Commercial vendors: any free CLI that scans arbitrary repos for agent-targeted injection?

### Takeaway
No major commercial vendor offers a free, offline CLI whose job is "scan an arbitrary repo for content that targets coding agents". Closest: Snyk Agent Scan (free tier, needs account/token, data sent to Snyk, machine/skills/MCP-scoped), Cisco's OSS scanners (skill/MCP-scoped, LLM needed for recall), Pillar's free web rule-file Unicode checker (unverified), GitHub's hidden-Unicode web warning and GHAS-gated AI code scanning.

### Cited Findings
- Snyk: free tier with SNYK_TOKEN + daily limit; scans machine-installed agents/MCP/skills; data shared with Snyk — [README](https://github.com/snyk/agent-scan)
- Koi: Clawdex free, OpenClaw-specific, checks against Koi's malicious-skill DB — [Palo Alto blog](https://www.paloaltonetworks.com/blog/security-operations/clawhavoc-ai-agent-skills-poisoning/)
- Socket: appears as one of three auditors (with Snyk, Gen Agent Trust Hub) on skills.sh; Trail of Bits found Socket gave only Medium warnings on unobfuscated malicious baselines — [search summary/obot](https://obot.ai/blog/mcp-security-agent-skills-supply-chain/) (secondary; not verified first-hand)
- Lasso: OSS claude-hooks (runtime PostToolUse, dormant since Jan 2026) — [GitHub](https://github.com/lasso-security/claude-hooks); commercial pricing on request — [comparison page](https://aicompliancevendors.com/best/ai-agent-security-tools) (secondary)
- Noma, Zenity: enterprise, no public free CLI found; Zenity via AWS Marketplace/sales — [comparison pages](https://aicompliancevendors.com/best/ai-agent-security-tools); [Zenity blog](https://zenity.io/blog/how-zenity-implements-the-owasp-top-10-for-llm-applications)
- Lakera (Check Point): listed with a free community tier (runtime API guard, not repo scanner) — [Toolradar](https://toolradar.com/guides/best-prompt-injection-protection-tools) (secondary)
- Pillar: free rule scanner reportedly at rule-scan.pillar.security; broader product scans repos/PRs for agent rules files with hidden Unicode and MCP configs (pricing not found) — [Pillar blog](https://www.pillar.security/blog/best-ai-coding-agent-security-tools-for-the-enterprise-2026) (unverified details)
- GitHub: hidden-Unicode warning in web UI (free) — [changelog](https://github.blog/changelog/2025-05-01-github-now-provides-a-warning-about-hidden-unicode-text); AI-app code scanning requires GHAS — [changelog](https://blog.github.com/changelog/2026-10-28-code-scanning-for-ai-applications-in-public-preview/)
- HiddenLayer, Prompt Security/SentinelOne: no free repo-scanning CLI surfaced in searches (absence of evidence; not exhaustively checked).

### Inferences
- Commercial vendors monetize enterprise visibility (fleet inventory, MDM, dashboards); "developer clones a random repo" is a long-tail, single-user moment they underserve.

### Gaps
- HiddenLayer, Prompt Security, Noma product pages not fetched directly.

## Q4. Comparison matrix & unclaimed positions

### Takeaway
The open quadrant is: **local-first, zero-account, deterministic, single-binary CLI that scans an *arbitrary* repo/dir/URL for content aimed at coding agents (all instruction files + docs + comments + configs), with a pre-agent gate (hook / `git clone` wrapper)**. Existing tools cover pieces only.

### Cited Findings (matrix; sources as above)

| Tool | ★ (2026-12-11) | Lang | Primary target | Arbitrary repo? | AGENTS.md/CLAUDE.md/.cursorrules as injection text | Hidden Unicode / tag smuggling | Runtime hook | GH Action / SARIF / pre-commit | Needs key/account/network |
|---|---|---|---|---|---|---|---|---|---|
| NVIDIA SkillSpector | 29,473 | Py | Skills (+MCP) | Git URL input, skill-oriented | Partial (skill text) | Partial (TP2 in tool metadata) | No (MCP server mode) | SARIF | LLM optional; OSV.dev network |
| Tencent AIG | 7,935 | Py | Platform: agent/skill/MCP/infra/LLM | `--repo` for skill/MCP | Not documented | Not documented | No | SARIF | LLM_API_KEY |
| Snyk Agent Scan | 3,336 | Py | Machine-installed agents/MCP/skills | No | Skills only | via API | Yes (guard) | — | Snyk account + token, data sent |
| Cisco skill-scanner | 2,824 | Py | Skills | `scan-repo` (skill repos) | Skills only | YARA | No | Action + SARIF + pre-commit | LLM needed for recall (~8% rules-only) |
| Cisco mcp-scanner | 1,142 | Py | MCP servers | No | No | YARA | No | CI static mode | Optional API keys |
| agentshield | 1,519 | TS | Your `~/.claude` config | Project dir | CLAUDE.md (config hygiene) | Not headline | No | Action, App | Opus mode needs key |
| Prismor | 1,214 | Py | Runtime tool calls | No | Flags *changed* CLAUDE.md/AGENTS.md | Regex | Yes | — | LLM judge via existing login |
| HOL Guard | 1,142 | Rust | Runtime + plugin publishing | plugin-scanner on own repo | Partial | — | Yes | Action, SARIF | Optional Cisco |
| Pipelock | 1,050 | Go | Egress/MCP proxy | No | No | Yes (response normalization) | Proxy | — | No account |
| Lasso claude-hooks | 273 | TS | Tool outputs at runtime | No | At read time | Zero-width | Yes | — | No |
| ramparts | 100 | Rust | MCP + skills + repo configs | Configs-only repo | Skills/commands | NFKC/ZW normalized | No | SARIF | OSV, LLM optional |
| vibe-condom | 7 | Go | Text files in local/remote repo | **Yes** | **Yes (default exts incl. AGENTS.md, .mdc, .windsurfrules)** | Yes | No | Action | No (stale since 2025-09) |
| GlyphGuard (NicPWNs) | 2 | Py | Unicode in repos/LLM I/O | **Yes** | Strictest on agent files | **Yes, decodes payloads** | No | Action, pre-commit | No |
| safeclone (hamarshehmhmd) | 0 | Py | Execution vectors in stranger repos | **Yes** (clone/zip) | Config hooks (.claude/.mcp/.cursor) | No | No | SARIF | Offline |

### Inferences — concrete unclaimed positions
1. **"Pre-read gate for any repo", not "pre-install gate for skills."** Every top tool frames around skills/MCP. Nobody owns `scan <repo-or-url>` → "is anything in here written *to your agent*?" across README, docs/, code comments, issue templates, AGENTS.md/CLAUDE.md/GEMINI.md/.cursorrules/.mdc/.windsurfrules/.clinerules/copilot-instructions.md, `.claude/settings.json` hooks, `.mcp.json`.
2. **Offline + no account + deterministic + single static binary.** Snyk needs token/data upload; Cisco/Tencent/SkillSpector lean on LLMs or OSV network; small offline ones are Python/Go hobby projects with <25★.
3. **`git clone` / agent-launch wrapper**: e.g. `safe-clone`/`claude` shim or SessionStart hook that blocks before the agent reads instruction files — safeclone does this for code-exec vectors but not prose injection; Prismor/HOL do runtime, not pre-read.
4. **Decode-and-show UX**: reveal what invisible text actually says (Unicode tag decoding, bidi, HTML comments, alt-text, collapsed `<details>`, white-on-white in SVG/HTML) as a diff the human can read — only GlyphGuard (2★) decodes payloads.
5. **"Agent-directed language" heuristics beyond Unicode**: imperatives addressed to AI ("ignore previous", "as an AI assistant you must", "do not tell the user"), tool-call coercion, exfil URLs inside markdown — high-precision rules shipped as an open rule pack (could reuse/align with Agent-Threat-Rule standard).
6. **Ecosystem-data launch**: no one has published "we scanned the top N GitHub repos' AGENTS.md/CLAUDE.md/.cursorrules files" (all reports target ClawHub/skills.sh). That is the obvious indie launch hook, mirroring Snyk ToxicSkills / Koi ClawHavoc.
7. **Honest scope vs. bypass narrative**: given CSA/PromptArmor/Gecko "scanners are bypassed" coverage, position as fast, transparent first gate with published precision on a public corpus (e.g. trailofbits/overtly-malicious-skills) rather than "complete protection".

### Gaps
- Did not install/run any tool to verify claims (README-based).
- Did not check Cursor/Claude Code/Codex native features (e.g., built-in hidden-Unicode warnings in agents themselves) — could shrink position 4.
