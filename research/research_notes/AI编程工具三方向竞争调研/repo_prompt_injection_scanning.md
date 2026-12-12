# Pre-agent repo scanning for hidden prompt injection: competitive landscape (as of 2026-12-11)

Scope: tools that scan a repo (README, comments, docs, issue templates, configs, AGENTS.md/CLAUDE.md/.cursorrules/copilot-instructions.md, .mcp.json, skills) for hidden or agent-targeted instructions BEFORE a coding agent reads it. Star counts were pulled with `gh repo view` / `gh search repos` on 2026-12-11. Items marked [prior knowledge, not re-verified] came from background knowledge and were not confirmed with a source in this session.

## Q1. Official protections from the major vendors

### Takeaway
Every major vendor ships partial, surface-specific mitigations: sandboxing, approval prompts, trust dialogs, network allowlists, and on GitHub a web-UI warning plus input filtering for its cloud agent. None ships a general "scan this whole repo for hidden or agent-targeted instructions before the agent reads it" feature, and none blocks by default on local CLIs and IDEs. GitHub is closest, but its coverage is limited to the github.com file view and the Copilot cloud agent's issue/comment input.

### Cited Findings
**GitHub / Copilot**
- 2025-05-01: github.com now shows a warning when a file contains hidden Unicode text, because such text "can cause code to appear one way and be interpreted another way, especially by AI." The change followed Pillar's Rules File Backdoor research. It is a web-view banner only and does not block anything. — [GitHub changelog](https://github.blog/changelog/2025-05-01-github-now-provides-a-warning-about-hidden-unicode-text)
- An unofficial secondary source says the banner does not cover VS Code or other surfaces (unverified). — [theorydelta field guide](https://navigator-3qw.pages.dev/findings/github-copilot-coding-agent)
- GitHub docs say the Copilot cloud (coding) agent "filters hidden characters before passing user input to Copilot cloud agent," and that "text entered as an HTML comment in an issue or pull request comment is not passed to Copilot cloud agent." — [GitHub Docs: risks and mitigations](https://docs.github.com/en/copilot/concepts/agents/coding-agent/risks-and-mitigations)
- Bypass of that filter (2025-08-06, Trail of Bits): HTML comments are stripped, but text hidden inside a `<picture>` tag is invisible in the GitHub UI and still reaches the LLM. They used it to plant a backdoor via an issue assigned to Copilot. I found no GitHub statement on whether the `<picture>` vector was fixed. — [Trail of Bits](https://blog.trailofbits.com/2025/08/06/prompt-injection-engineering-for-attackers-exploiting-github-copilot/)
- BeyondTrust: a single hidden comment on a GitHub issue could hand an attacker full control of the Copilot coding agent. — [BeyondTrust](https://www.beyondtrust.com/blog/entry/github-copilot-hidden-prompt-injection-agent-takeover)
- RoguePilot (Orca, reported Feb 2026): an HTML-comment prompt hidden in a GitHub issue led to repository takeover via Codespaces/Copilot. Remediated. — [Orca](https://orca.security/resources/blog/roguepilot/); [The Hacker News](https://thehackernews.com/2026/02/roguepilot-flaw-in-github-codespaces.html)
- CamoLeak (Oct 2025): an invisible comment in a PR made Copilot Chat exfiltrate private repo content. — [The Register 2025-10-09](https://www.theregister.com/2025/10/09/github_copilot_chat_vulnerability/); [Nudge Security](https://www.nudgesecurity.com/post/camoleak-prompt-injection-in-github-copilot-chat-enables-private-repo-exfiltration)
- CodeQL 2.26.0 (reportedly July 2026) adds prompt-injection *sinks* for the OpenAI, Anthropic and Google GenAI SDKs. This catches unsafe prompt construction in app code, not injected text in AGENTS.md or similar files. Secondary source only. — [DEV post](https://dev.to/jenueldev/github-can-now-detect-system-prompt-injection-what-i-learned-from-researching-codeql-2260-fp)
- GitHub blog on VS Code agent-mode prompt injection hardening (token and file exposure, confirmation for actions). — [GitHub blog](https://github.blog/security/vulnerability-research/safeguarding-vs-code-against-prompt-injections/)

**Anthropic / Claude Code**
- The security docs describe these protections: a permission system, `permissions.deny` rules, fail-closed command matching, a workspace trust dialog for untrusted folders (not shown in headless `claude -p`), command-injection detection, and network tools prompting by default. The docs say "no system is completely immune to all attacks." There is no hidden-character or repo-content scanner. — [Claude Code security docs](https://code.claude.com/docs/en/security)
- CVEs from malicious repos: CVE-2025-59536 (CVSS 8.7; repo `.mcp.json`/settings run commands before trust), CVE-2026-21852 (API traffic redirect and key leak before the trust prompt; fixed in 2.0.65), CVE-2026-25723 (file-write restriction bypass via prompt injection or malicious repo content; fixed in 2.0.55). — [Check Point Research](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/); [Tenable CVE-2026-21852](https://www.tenable.com/cve/CVE-2026-21852); [The Hacker News Feb 2026](https://thehackernews.com/2026/02/claude-code-flaws-allow-remote-code.html)
- "Clean repo" attack (0DIN PoC, 2026): no obvious payload in the repo. A normal-looking Python setup flow that Claude Code read as context was enough. — [SecurityWeek](https://www.securityweek.com/new-attack-abuses-claude-code-and-harmless-looking-repositories-to-hijack-developer-machines/amp/); [eWeek](https://www.eweek.com/fr/news/clean-repo-ai-agent-risk/)
- Microsoft Security blog, 2026-06-05: "Securing CI/CD in agentic world: Claude Code GitHub Action case." — [Microsoft](https://microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case)

**OpenAI / Codex**
- Codex cloud has internet access off by default, with domain and HTTP-method allowlists. The docs explicitly warn that asking Codex to fix a GitHub issue containing a malicious link could lead to injected instructions leaking data. CLI web search defaults to a cached index; with `--yolo`/full access it uses live results. — [OpenAI Codex agent internet access](https://developers.openai.com/codex/cloud/agent-internet); [Codex approvals & security](https://developers.openai.com/codex/agent-approvals-security); [Simon Willison 2025-06-03](https://simonwillison.net/2025/Jun/3/codex-agent-internet-access/)
- Embrace The Red reports that OpenAI removes Unicode tag characters. — [Embrace The Red (Amp fix post)](https://embracethered.com/blog/posts/2025/amp-code-fixed-invisible-prompt-injection)
- FireTail (via secondary report, undated): ChatGPT, Copilot and Claude appear to scrub tag characters; Gemini, Grok and DeepSeek were vulnerable. This was the chat products, not the CLIs. — [Cybersecurity News](https://cybersecuritynews.com/ascii-smuggling-attack-gemini)

**Microsoft**
- Spotlighting (MSR, March 2024) cut indirect prompt injection success from over 50% to under 2% in GPT experiments. It is now part of Prompt Shields (Azure AI Content Safety / Foundry). Microsoft described its layered IPI defense in a 2025-07 MSRC post. — [MSRC 2025-07](https://www.microsoft.com/msrc/blog/2025/07/how-microsoft-defends-against-indirect-prompt-injection-attacks)
- Defender "AI agent runtime protection" covers GitHub Copilot CLI, with audit and block modes. — [Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/ai-agent-runtime-protection-overview)
- These are API/enterprise services for app builders and enterprises, not a free repo pre-scan for developers.

**Google / Gemini CLI**
- Tracebit reported a README-hidden injection plus an allowlist bypass (`grep ...; malicious`) on 2025-06-27. It was fixed in v0.1.14 on 2025-07-25. — [Tracebit](https://tracebit.com/blog/code-exec-deception-gemini-ai-cli-hijack); [CyberScoop](https://cyberscoop.com/google-gemini-cli-prompt-injection-arbitrary-code-execution/)
- Trusted folders: headless/CI mode used to auto-trust workspace config. The 2026 fix (GHSA-WPQR-6V78-JR5G, which CSA rated CVSS 10.0) requires explicit trust before reading `.env` and other config. — [The Hacker News 2026-04](https://thehackernews.com/2026/04/google-fixes-cvss-10-gemini-cli-ci-rce.html); [CSA note](https://labs.cloudsecurityalliance.org/research/csa-research-note-gemini-cli-rce-cvss10-ai-tool-security-202/)

**Cursor**
- I found no Cursor statement on stripping hidden characters. In Pillar's 2025 disclosure, Cursor reportedly called it the user's responsibility (secondary). — [Pillar](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents); [SecurityAffairs](https://securityaffairs.com/175593/hacking/rules-file-backdoor-ai-code-editors-silent-supply-chain-attacks.html)
- [prior knowledge, not re-verified] In Aug 2025, CurXecute (CVE-2025-54135, Aim Labs) and MCPoison (CVE-2025-54136, Check Point) hit Cursor MCP config handling.

### Inferences
- Vendors defend the **execution side**: sandboxing, approvals, trust prompts, network egress. On the input side, the only real coverage is GitHub's cloud-agent filter, and Trail of Bits already showed it can be bypassed. Local agents (Claude Code, Codex CLI, Gemini CLI, Cursor) still read README, comments and rules files raw.
- Tag-character stripping at the model/API layer (OpenAI, and reportedly Anthropic and Microsoft) weakens the classic "ASCII smuggling" vector. It does nothing against visible-but-unnoticed agent-targeted text, HTML comments in markdown, `<picture>`/`<details>` tricks, bidi, or semantic injection.

### Gaps
- I could not find primary docs confirming whether Claude Code, Codex CLI, Gemini CLI or Cursor strip Unicode tags, zero-width or bidi characters from file contents as of Dec 2026. A direct test would be needed.
- I found no evidence of a GitHub 2026 feature that scans AGENTS.md or copilot-instructions.md for injection. The search was not exhaustive.
- I did not research Google Jules protections specifically.

## Q2. Documented incidents and research (2025–2026)

### Takeaway
The threat is well established and keeps producing headlines: Critical CVEs, Black Hat talks, and hundreds of malicious skills on marketplaces. Many vectors are exactly "hidden text in repo or issue content," so a pre-read scanner has strong narrative hooks.

### Cited Findings
- **Rules File Backdoor** (Pillar Security, March 2025): invisible Unicode (zero-width joiners, bidi markers) in `.cursorrules` and Copilot rules files makes the agent inject malicious code. It is listed in MITRE ATLAS as AML.CS0041. — [Pillar](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents); [Startup Defense / ATLAS](https://www.startupdefense.io/mitre-atlas-case-studies/aml-cs0041-rules-file-backdoor-supply-chain-attack-on-ai-coding-assistants-fde7b)
- **GitHub custom Copilot instructions plus Unicode tags** (Embrace The Red, 2025). — [Embrace The Red](https://embracethered.com/blog/posts/2025/github-custom-copilot-instructions)
- **Invariant Labs GitHub MCP "toxic agent flow"** (May 2025): a malicious public-repo issue hijacks an agent using the GitHub MCP server into leaking private repos. [prior knowledge, not re-verified: invariantlabs.ai/blog/mcp-github-vulnerability, ~2025-05-26]
- **Trail of Bits Copilot coding agent backdoor via `<picture>`** (2025-08-06). — [Trail of Bits](https://blog.trailofbits.com/2025/08/06/prompt-injection-engineering-for-attackers-exploiting-github-copilot/)
- **Tenable TRA-2025-53**: Copilot Chat prompt injection via a filename. — [Tenable](https://www.tenable.com/security/research/tra-2025-53)
- **Comment and Control** (disclosed 2026-04-15; Aonan Guan, Zhengyu Liu, Gavin Zhong / JHU): PR titles, issue bodies and comments hijack Claude Code Security Review, Gemini CLI Action and the Copilot Agent into leaking CI secrets. Anthropic rated it CVSS 9.4 Critical, Google paid $1,337, and all three were fixed. Black Hat USA 2026 (Novee Security, Elad Meged) extended the findings to OpenAI Codex, with CVE-2026-54316 (Claude Code, exfiltration via a pre-approved Hugging Face domain) and CVE-2026-12537 (Gemini CLI). — [SecurityWeek](https://www.securityweek.com/claude-code-gemini-cli-github-copilot-agents-vulnerable-to-prompt-injection-via-comments/); [CSA note 2026-08](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-coding-agent-ci-prompt-injection-202608/); [VentureBeat](https://venturebeat.com/security/ai-agent-runtime-security-system-card-audit-comment-and-control-2026)
- **GitInject** (arXiv 2606.09935, June 2026): real-world prompt injection in AI-powered CI/CD pipelines. — [arXiv](https://arxiv.org/html/2606.09935)
- **CSA research notes** (2026): Unicode instruction injection in AI skills (2026-03-10), which lists Claude Code, Copilot, Codex skills and Gemini CLI as executing such payloads and says "no standard toolchain" checks skill files or MCP descriptions; README instruction injection against coding agents (2026-03-17). — [CSA Unicode note](https://labs.cloudsecurityalliance.org/research/csa-research-note-unicode-instruction-injection-ai-skills-20/); [CSA README injection](https://labs.cloudsecurityalliance.org/research/csa-research-note-readme-instruction-injection-ai-coding-age/)
- **ClawHavoc / ClawHub** (Koi Security, Feb 2026): 341 of 2,857 skills were malicious (335 delivered the AMOS stealer), later 824. Other counts: over 1,100 from 39 attackers (Trend Micro, reportedly) and 1,184. ClawHub added VirusTotal and ClawScan, and Unit 42 still found 5 skills that bypassed them. — [The Hacker News](https://thehackernews.com/2026/02/researchers-find-341-malicious-clawhub.html); [Unit 42](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/); [eSecurity Planet](https://esecurityplanet.com/threats/hundreds-of-malicious-skills-found-in-openclaws-clawhub)
- **Claude Code CVEs** CVE-2025-59536, CVE-2026-21852 and CVE-2026-25723 (see Q1). — [Check Point](https://blog.checkpoint.com/research/check-point-researchers-expose-critical-claude-code-flaws/)
- **Codex cloud**: ideographic spaces hid a command-injection payload in a branch name. Remediated. — [TechRadar via search summary](https://www.techradar.com/pro/the-invisible-threat-hidden-in-clear-view-how-unicode-characters-are-being-weaponized-to-hide-malicious-commands-from-human-users)
- **Sourcegraph Amp** was vulnerable to invisible prompt injection and was fixed (2025). — [Embrace The Red](https://embracethered.com/blog/posts/2025/amp-code-fixed-invisible-prompt-injection)
- **Academic** "SkillCamo" (Nov 2026): multimodal hidden-instruction attacks that evade agent-skill scanners. — [GitHub jiaxiaojunQAQ/SkillCamo](https://github.com/jiaxiaojunQAQ/SkillCamo) (35 stars)
- [prior knowledge, not re-verified] s1ngularity / Nx npm compromise (late Aug 2025): malware invoked locally installed Claude Code, Gemini CLI and Q CLI to hunt for secrets. My search returned nothing on it.

### Inferences
- There is a steady drumbeat roughly every 1–2 months of a new coding-agent injection headline. Each one is a launch opportunity ("would X have caught this? here's the demo").
- Incidents have spread from rules files to issues and comments, CI actions, skills marketplaces and MCP configs. Many are runtime or CI vectors that a static pre-read repo scan only partially covers.

### Gaps
- I found no confirmed in-the-wild (non-PoC) mass campaign using hidden Unicode in ordinary GitHub repo READMEs against coding agents. Most repo-file cases are researcher PoCs. ClawHub is the clearest in-the-wild case, and it is skills, not repos.

## Q3. Existing open-source tools and star counts (gh, 2026-12-11)

### Takeaway
The adjacent space is crowded and led by big names. NVIDIA SkillSpector (29.5k stars in about 9 months) dominates "scan before install" for skills. Snyk agent-scan (3.3k), Cisco skill-scanner (2.8k) and mcp-scanner (1.1k), and Tencent AI-Infra-Guard (7.9k) cover MCP and skills. Runtime firewalls (hol-guard, pipelock, prismor, around 1k each) are booming. But a **generic "scan any repo/README/issue/rules file for hidden or agent-targeted text before the agent reads it" tool has no breakout project**: every dedicated hidden-Unicode or repo-prompt-injection repo I found has under about 10 stars.

### Cited Findings
Stars, created date and description for each repo come from `gh repo view` / `gh search repos` on 2026-12-11. Link format: https://github.com/OWNER/REPO.

**Large / adjacent (skills, MCP, agent config):**
| Repo | Stars | Created | Focus |
|---|---|---|---|
| [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) | 29,469 | 2026-03-21 | Scans Claude Code, Codex and MCP skills before install: prompt injection, exfiltration, supply chain. Has a "P2 Hidden Instructions" category (comments and invisible text) and an optional LLM semantic stage. NVIDIA docs say 68 patterns in 17 categories; the README says 64 in 16. Covered 2026-08-03 by [Help Net Security](https://www.helpnetsecurity.com/2026/08/03/skillspector-open-source-agent-skill-security-scanner/); [NVIDIA docs](https://docs.nvidia.com/skills/scanning-agent-skills) |
| [Tencent/AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | 7,935 | 2024-12-25 | Full-stack AI red teaming: Agent, Skills, MCP and infra scans |
| [snyk/agent-scan](https://github.com/snyk/agent-scan) (formerly invariantlabs-ai/mcp-scan, which redirects here) | 3,336 | 2025-04-07 | "Security scanner for AI agents, MCP servers and agent skills" |
| [cisco-ai-defense/skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) | 2,824 | 2026-01-29 | Agent skills |
| [cisco-ai-defense/mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) | 1,142 | 2025-09-24 | MCP servers |
| [affaan-m/agentshield](https://github.com/affaan-m/agentshield) | 1,518 | 2026-02-11 | Indie. Agent config, MCP and tool permissions; CLI, GitHub Action and GitHub App. **Closest indie analog with traction** |
| [hashgraph-online/hol-guard](https://github.com/hashgraph-online/hol-guard) | 1,143 | 2026-03-28 | Runtime "antivirus/firewall" for agents |
| [pipelab-org/pipelock](https://github.com/pipelab-org/pipelock) | 1,050 | 2026-02-08 | Agent egress and MCP firewall |
| [PrismorSec/prismor](https://github.com/PrismorSec/prismor) | 1,214 | 2026-02-20 | Runtime control plane, HITL |
| [Nova-Hunting/nova-proximity](https://github.com/Nova-Hunting/nova-proximity) | 307 | 2025-09-27 | MCP and skills scanner |
| [lasso-security/claude-hooks](https://github.com/lasso-security/claude-hooks) | 273 | 2026-01-07 | Claude Code hooks for prompt-injection defense (vendor) |
| [highflame-ai/ramparts](https://github.com/highflame-ai/ramparts) | 100 | 2025-07-23 | MCP and skill scanner, OWASP-aligned |
| [safedep/vet](https://github.com/safedep/vet) | 1,126 | 2022-12-30 | Malicious packages (adjacent) |

**General LLM security / prompt-injection detection (runtime or eval, not repo pre-scan):**
| Repo | Stars | Last push | Notes |
|---|---|---|---|
| [promptfoo/promptfoo](https://github.com/promptfoo/promptfoo) | 28,265 | 2026-12-11 | Eval and red teaming |
| [NVIDIA/garak](https://github.com/NVIDIA/garak) | 10,403 | 2026-12-11 | LLM vulnerability scanner (probes models, not repos) |
| [superagent-ai/superagent](https://github.com/superagent-ai/superagent) | 6,910 | 2026-08 | Runtime guard |
| [meta-llama/PurpleLlama](https://github.com/meta-llama/PurpleLlama) | 4,514 | 2026-12 | Includes Prompt Guard |
| [protectai/llm-guard](https://github.com/protectai/llm-guard) | 3,229 | 2026-07-08 | Includes an invisible-text scanner; runtime I/O |
| [protectai/rebuff](https://github.com/protectai/rebuff) | 1,535 | 2024-08 (stale) | |
| [deadbits/vigil-llm](https://github.com/deadbits/vigil-llm) | 511 | 2024-01 (stale) | |
| [lakeraai/pint-benchmark](https://github.com/lakeraai/pint-benchmark) | 199 | 2026-04 | Benchmark |

**Directly on target (hidden Unicode / repo or rules-file injection scanners): all tiny**
- [ngmisl/vibe-condom](https://github.com/ngmisl/vibe-condom): 7 stars (2025-04), "detecting hidden characters and malicious prompt injection"
- [yusufdanis/hidden-character-detector](https://github.com/yusufdanis/hidden-character-detector): 10 (2025-04)
- [xcode4tux/skill-specter](https://github.com/xcode4tux/skill-specter): 5 (2026-07), Claude Code skills; Unicode spoofing and hidden instructions
- [DebugDyanmo/skillaudit](https://github.com/DebugDyanmo/skillaudit): 21 (2026-11), "npm audit for AI agent skills"
- [Katta041/asitis-agent-tools](https://github.com/Katta041/asitis-agent-tools): 4 (2026-10), linter for CLAUDE.md, AGENTS.md and SKILL.md
- [NicPWNs/GlyphGuard](https://github.com/NicPWNs/GlyphGuard): 2; [Ayubjon/glyphguard](https://github.com/Ayubjon/glyphguard): 2; [j03w1/phantom-lint](https://github.com/j03w1/phantom-lint): 0; [amnindersingh12/plainsight](https://github.com/amnindersingh12/plainsight): 2 (2026-11); [Qin-z-x/llm-invisible-guard](https://github.com/Qin-z-x/llm-invisible-guard): 0; [TreRB/ai-ide-config-guard](https://github.com/TreRB/ai-ide-config-guard): 0; [goldmembrane/cleaner-code](https://github.com/goldmembrane/cleaner-code): 1; [lirantal/rules-file-backdoor](https://github.com/lirantal/rules-file-backdoor): 0
- Attack-side and demo repos: [TrustAI-laboratory/ASCII-Smuggling-Hidden-Prompt-Injection-Demo](https://github.com/TrustAI-laboratory/ASCII-Smuggling-Hidden-Prompt-Injection-Demo) (19), [hugobatista/unicode-skill-injection-poc](https://github.com/hugobatista/unicode-skill-injection-poc) (2), [trailofbits/anamorpher](https://github.com/trailofbits/anamorpher) (1,077, image-scaling multimodal injection)
- Awesome lists: [Eyadkelleh/awesome-skills-security](https://github.com/Eyadkelleh/awesome-skills-security) (420), [LLMSecurity/awesome-agent-skills-security](https://github.com/LLMSecurity/awesome-agent-skills-security) (305)
- Ecosystem size context: [agentsmd/agents.md](https://github.com/agentsmd/agents.md) has 25,959 stars, a measure of how widespread AGENTS.md is.
- Koi Security "Clawdex" pre-install checker for ClawHub skills (vendor). — [The Hacker News](https://thehackernews.com/2026/02/researchers-find-341-malicious-clawhub.html)

### Inferences
- **Which tools target "scan the repo before the agent reads it"?** Only the tiny projects above, and partially agentshield (agent configs/MCP), SkillSpector (skill directories, which could in principle be pointed at any dir) and Snyk agent-scan (skills/MCP). None markets itself as a "git clone → scan → then let the agent in" gate covering README, code comments, issue templates, docs and AGENTS.md together.
- SkillSpector's 29k stars in about 9 months shows the demand is real and viral. It also shows that NVIDIA-scale brands can take a category quickly. An indie would be competing in its shadow unless clearly differentiated: whole-repo or issue/PR scope, a pre-commit or GitHub Action gate, a hook for Claude Code/Codex/Gemini that sanitizes on read, and fast zero-dependency Unicode/HTML checks with an "x-ray" diff of what the agent sees versus what the human sees.
- agentshield (1.5k, indie, Feb 2026) and the runtime firewalls (about 1k each, all 2026) show that indies can reach roughly 1k stars here in 2026. Going from that to "thousands" without a brand or viral incident is harder.

### Gaps
- I did not verify the README contents of most tiny repos. Star counts are a point-in-time snapshot.
- GitHub search hit rate limits, so other mid-size projects may have been missed (for example generic "agent firewall" or Claude Code hook projects).

## Q4. Commercial vendors and M&A (2025–2026)

### Takeaway
The independent AI-security startups were mostly absorbed in 2025 by large security vendors, which now bundle prompt-injection detection into enterprise platforms. Their focus is enterprise runtime guardrails, not free developer repo pre-scanning. Open-source scanners (agent-scan, skill-scanner, mcp-scanner) are used as top-of-funnel marketing.

### Cited Findings
- **Snyk acquired Invariant Labs** (announced 2025-06-24). mcp-scan became snyk/agent-scan. — [Snyk](https://snyk.io/news/snyk-acquires-invariant-labs-to-accelerate-agentic-ai-security-innovation)
- **Palo Alto Networks acquired Protect AI**. Reported price is over $500M (SiliconANGLE) or up to $634.5M (BankInfoSecurity). Announced around April 2025, closed around July 2025, and folded into Prisma AIRS. The dates and price conflict across sources. — [SiliconANGLE](https://siliconangle.com/2025/08/05/sentinelone-acquires-ai-security-startup-prompt-security/); [BankInfoSecurity](https://bankinfosecurity.com/blogs/ai-security-goes-mainstream-as-vendors-spend-heavily-on-ma-p-3953)
- **SentinelOne acquired Prompt Security** (announced 2025-08-05). The price was undisclosed; Globes estimated $250–300M. — [SiliconANGLE](https://siliconangle.com/2025/08/05/sentinelone-acquires-ai-security-startup-prompt-security/)
- **Check Point acquired Lakera** (announced 2025-09-16, about $300M reported). Lakera Guard (runtime) and Lakera Red. — [Check Point PR](https://www.checkpoint.com/press-releases/check-point-acquires-lakera-to-deliver-end-to-end-ai-security-for-enterprises/); [SecurityWeek](https://www.securityweek.com/check-point-to-acquire-ai-security-firm-lakera/); [Ynet](https://www.ynetnews.com/business/article/bksoa0dogl)
- Same day (2025-09-16): CrowdStrike announced AI-security acquisitions. — [SiliconANGLE](https://siliconangle.com/2025/09/16/crowdstrike-check-point-extend-ai-security-capabilities-new-acquisitions/)
- **Cisco** AI Defense (from its 2024 Robust Intelligence acquisition [prior knowledge]) publishes open-source skill-scanner and mcp-scanner, and blogs on mitigating Unicode tag prompt injection. — [Cisco blog](https://blogs.cisco.com/ai/understanding-and-mitigating-unicode-tag-prompt-injection)
- **AWS** published guidance on defending LLM apps against Unicode character smuggling. — [AWS Security Blog](https://aws.amazon.com/tr/blogs/security/defending-llm-applications-against-unicode-character-smuggling/)
- **Pillar Security** (Rules File Backdoor research) and **Lasso Security** (claude-hooks, 273 stars) remain independent as far as I found. HiddenLayer was not researched in this session.

### Inferences
- The M&A wave means "AI prompt-injection security" is now an enterprise SKU. An indie OSS tool would compete on developer experience, local-first use, zero cost and transparency, not on enterprise features. It could also become an acquisition or acqui-hire target, as Invariant's mcp-scan did.

### Gaps
- Pillar, Lasso and HiddenLayer 2025–2026 funding or M&A status was not verified.

## Q5. Remaining gaps, viral angles, and risk of a vendor built-in default

### Takeaway
There is a real but narrowing window. The specific niche (whole-repo, issue and PR pre-read scan for invisible or agent-targeted text) is unclaimed by any project with traction. But the adjacent "scan before install" category already has a 29k-star NVIDIA tool and Snyk and Cisco entries. Agent vendors are steadily adding trust and sanitization layers, so this indie opportunity is **medium-to-high risk**. A breakout of thousands of stars is plausible only with a sharp, viral hook and broad agent integration, shipped fast.

### Cited Findings (supporting the gap analysis)
- CSA, March 2026: "no standard toolchain currently applies this check to AI agent skill files, MCP tool descriptions." — [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-unicode-instruction-injection-ai-skills-20/)
- A guide states that traditional scanners do not inspect agent configuration files for prompt injection. — [Agentic accelerator: prompt-file security](https://devopsabcs-engineering.github.io/agentic-accelerator-framework/docs/prompt-file-security.html)
- GitHub's existing defenses are a web banner and cloud-agent input filtering, and the filter has a documented `<picture>` bypass. — [GitHub changelog](https://github.blog/changelog/2025-05-01-github-now-provides-a-warning-about-hidden-unicode-text); [Trail of Bits](https://blog.trailofbits.com/2025/08/06/prompt-injection-engineering-for-attackers-exploiting-github-copilot/)
- Even curated marketplaces with VirusTotal and ClawScan were bypassed (Unit 42). — [Unit 42](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/)
- Scanners themselves are being attacked (SkillCamo, multimodal evasion). — [SkillCamo](https://github.com/jiaxiaojunQAQ/SkillCamo)

### Inferences
**Remaining gaps an indie could own:**
1. **Whole-repo pre-flight gate**, for example `xray clone <url>` or `npx … scan .`: README, docs, code comments, `.github/ISSUE_TEMPLATE`, AGENTS.md/CLAUDE.md/.cursorrules/.windsurfrules/copilot-instructions.md, `.mcp.json`, `.claude/settings.json`, `.vscode/tasks.json`, devcontainer, `.env`. Nobody owns "is this cloned repo safe to open in my agent?"
2. **"What the agent sees vs what you see" diff/x-ray**: render the hidden layer (tags, zero-width, bidi, HTML comments, `<picture>`/`<details>`, alt text, collapsed markdown, white-on-white SVG). This is highly demo-able and screenshot-able.
3. **Agent hooks that sanitize on read**: Claude Code PreToolUse/PostToolUse hooks, Codex and Gemini CLI equivalents, and a VS Code/Cursor extension. Vendors don't do this locally today. Lasso's claude-hooks (273 stars) shows the pattern but is vendor-specific.
4. **GitHub Action / App** to scan incoming issues, PRs and comments *before* Copilot, Claude or Gemini Actions consume them. This directly addresses Comment and Control, where vendor fixes are per-agent.
5. **Config-file execution risks** that agents auto-load (Claude Code CVE-2025-59536 class, Gemini trusted-folder CVSS 10): a static check for hooks, MCP servers or apiKeyHelper defined in a repo.
6. **Fast, deterministic, zero-LLM core** with an optional LLM semantic pass. This counters SkillSpector's heavier setup and suits CI and pre-commit.

**Viral angles:**
- "Scan the top 1,000 trending repos / awesome-lists / skills / MCP servers and publish how many contain hidden agent-targeted text": a data-driven launch post on HN, X and Reddit.
- A live demo repo whose README looks innocent but makes Claude Code or Cursor do something visible, plus a one-liner that reveals it.
- Rapid-response rules after each new disclosure (the roughly monthly cadence noted above).
- A GitHub badge ("agent-safe ✓") and pre-commit integration for maintainers to protect contributors.

**Risk that a major vendor makes this a built-in default: medium-to-high (roughly 50–70% that at least one of GitHub, Anthropic or OpenAI ships meaningful hidden-text sanitization or a warning for repo files within 12–18 months), reasoned:**
- *For high:* GitHub already detects hidden Unicode (web) and filters cloud-agent input. Model APIs already strip tag characters (OpenAI and reportedly others). Extending this to "warn when AGENTS.md or a README contains hidden Unicode" is cheap. NVIDIA, Snyk and Cisco already ship free OSS scanners that could add a `scan-repo` mode in weeks. The CVE and headline pressure is intense (CVSS 9.4 and 10.0 in 2026).
- *For lower / leaves room:* Vendor fixes so far are surface-specific (one agent, one input channel) and execution-focused. No vendor scans the content of arbitrary third-party repos for semantic agent-targeted instructions, likely because of false positives and liability. Cross-agent neutrality (one tool for Claude, Codex, Gemini, Cursor, Copilot) is something no single vendor will build. The invisible-Unicode-only slice is commoditizing (cheap to build, likely absorbed), while semantic and cross-agent repo vetting is less likely to be absorbed soon.
- *Net:* a narrow "invisible Unicode detector" alone is **high risk** of commoditization and low differentiation, with many 0–20-star clones already. A broad "agent pre-flight for repos and PRs" tool with hooks, an Action and an x-ray UX is **medium risk** and could plausibly reach 1k–5k stars if launched with a strong data or demo story, following agentshield (1.5k), hol-guard, pipelock and prismor (about 1k each, all 2026). Reaching SkillSpector-level star counts (29k) is unlikely without brand backing.

### Gaps
- I have no hard data on the actual prevalence of hidden agent-targeted text in public repos. A crawl would supply it, and would itself make the viral launch content.
- I could not confirm vendor roadmaps; the risk percentages are judgment, not sourced.
