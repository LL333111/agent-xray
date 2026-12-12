# Prompt-injection pre-scan tool: integration points and go-to-market (as of 2026-12-11)

Method: official hook docs were pulled with curl on 2026-12-11 and grepped for exact field names. HN data comes from the hn.algolia.com API. GitHub star counts come from `gh api` on 2026-12-11. Other material comes from web search. Items marked [unverified] come only from secondary sources or search summaries.

## Q1. Where can a scanner hook into each coding agent? Which hooks can redact or replace content, and which can only block?

### Takeaway
By late 2026 every major agent has a hook system, and most copy the Claude Code schema. In Claude Code, Codex CLI, Gemini CLI and Copilot CLI, a PostToolUse/AfterTool hook can replace the tool output before the model sees it, so a scanner can redact rather than only block. Cursor's `beforeReadFile` can only allow or deny, and Cursor can only replace output for MCP tools. Windsurf and Kiro pre-hooks are documented as block-only. The best integration is one scanner binary with per-agent adapters on the "after read/fetch" hook, plus a SessionStart/UserPromptSubmit scan of instruction files (CLAUDE.md, AGENTS.md, skills).

### Cited Findings
**Claude Code** ([hooks docs](https://code.claude.com/docs/en/hooks), fetched 2026-12-11)
- There are 36 hook events. They include `SessionStart` (matchers: startup/resume/clear/compact/fork), `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `PostToolBatch`, `InstructionsLoaded`, `FileChanged`, `ConfigChange`, `SubagentStart` and `PreSkillShellCommand`. — [Claude Code hooks](https://code.claude.com/docs/en/hooks)
- **PostToolUse `updatedToolOutput`** "Replaces the tool's output with the provided value before it is sent to Claude." It works for built-in tools such as Read, WebFetch and Bash, not only MCP. `updatedMCPToolOutput` covers MCP tools only, and the docs say to prefer `updatedToolOutput`. Some tools ignore the field (AskUserQuestion, ExitPlanMode), and Cowork cloud sessions have limits. The docs also note that it "only changes what Claude sees" because the tool has already run. — [Claude Code hooks](https://code.claude.com/docs/en/hooks)
- With PostToolUse `decision:"block"` plus `reason`, the reason is added next to the result, but "Claude still sees the original output". Redaction therefore requires `updatedToolOutput`. — same source
- PreToolUse can deny via `hookSpecificOutput.permissionDecision:"deny"` or exit 2, and can rewrite the call via `updatedInput`. A failed or timed-out hook does not block unless `"onFailure":"block"` is set. — same source
- SessionStart and UserPromptSubmit can inject `additionalContext`. UserPromptSubmit can block; SessionStart cannot. — same source
- Plugins ship hooks in `hooks/hooks.json` using `${CLAUDE_PLUGIN_ROOT}`, which lets the scanner ship as a one-command plugin through a marketplace. Managed `allowManagedHooksOnly` blocks plugin hooks unless the enterprise force-enables the plugin. — same source

**OpenAI Codex CLI** ([Codex hooks](https://developers.openai.com/codex/hooks))
- Codex has hooks as of late 2026. Events: `SessionStart`, `SubagentStart`, `PreToolUse`, `PermissionRequest`, `PostToolUse`, `PreCompact`, `PostCompact`, `UserPromptSubmit`, `SubagentStop`, `Stop`, `SessionEnd`. Config lives in `~/.codex/hooks.json`, `config.toml` or repo `.codex/`. Non-managed hooks must be reviewed and trusted through `/hooks`. — [Codex hooks](https://developers.openai.com/codex/hooks)
- Tool coverage: shell/`exec_command` (matched as Bash), `apply_patch`, MCP tools and other local function tools. **Hosted tools such as WebSearch do not go through hooks.** The docs say to treat hooks "as a useful guardrail, not a complete enforcement boundary". — same source
- PostToolUse `decision:"block"` means "Codex records the feedback, replaces the tool result with that feedback". This is effectively a replacement or redaction path. `additionalContext` is capped by `additionalContextLimit` (example: 5000). PreToolUse supports `updatedInput` with `permissionDecision:"allow"`. — same source
- An MCP-tool hook handler type exists: a hook can call a tool on a connected MCP server. Cloud orchestration supports only global MCP hooks. — same source

**Gemini CLI** ([hooks reference](https://geminicli.com/docs/hooks/reference/); [Google launch blog, 2026-01-28](https://developers.googleblog.com/tailor-gemini-cli-to-your-workflow-with-hooks/))
- Hooks are enabled by default since v0.26.0. Events include `BeforeTool`, `AfterTool`, `BeforeModel` (can override `llm_request`), `BeforeToolSelection`, `AfterModel` and others. Hooks can be bundled in extensions. — [Gemini hooks](https://geminicli.com/docs/hooks/)
- AfterTool with `decision:"deny"` hides the real tool output, and the `reason` "**replaces** the tool result sent back to the model". Exit 2 also replaces the result with stderr. `additionalContext` appends. **BeforeModel can rewrite the whole outgoing request**, which makes it the strongest redaction point of any agent. — [Gemini hooks reference](https://geminicli.com/docs/hooks/reference/)

**Cursor** ([cursor.com/docs/hooks](https://cursor.com/docs/hooks))
- Agent hooks: `sessionStart`, `preToolUse`, `postToolUse`, `beforeShellExecution`, `beforeMCPExecution`, `afterMCPExecution`, **`beforeReadFile`**, `afterFileEdit`, `beforeSubmitPrompt`, `afterAgentResponse` and others. Tab hooks: `beforeTabFileRead` and `afterTabFileEdit`. Config lives in `.cursor/hooks.json` (project or user) plus team and enterprise dashboards. — [Cursor hooks](https://cursor.com/docs/hooks)
- `beforeReadFile` receives `file_path` and the full `content`, and returns only `permission: "allow"|"deny"` with `user_message`. **It cannot redact.** It fails open on crash or timeout unless `failClosed: true` is set. — same source
- `postToolUse` can replace output only for MCP tools (`updated_mcp_tool_output`). Otherwise it can only append `additional_context`. — same source
- Cursor also loads third-party hooks, Claude Code format included. — [third-party hooks](https://cursor.com/docs/agent/third-party-hooks)
- Odd observation [unverified]: the docs page fetched on 2026-12-11 calls the product "Grok Build", mentions `.grok/hooks/`, and links a grok.com dashboard. A rebrand or ownership change may have happened. Verify before writing copy.
- Forum reports say `beforeReadFile` and `beforeSubmitPrompt` do not fire in the cursor-agent CLI in some cases. — [Cursor forum](https://forum.cursor.com/t/cursor-cli-does-not-run-enterprise-or-team-beforesubmitprompt-hooks/173219) [unverified]

**GitHub Copilot CLI / cloud (coding) agent** ([hooks reference](https://docs.github.com/en/copilot/reference/hooks-configuration))
- Events include `sessionStart`, `userPromptSubmitted`, `userPromptTransformed`, `preToolUse` ("allow, deny, or modify" via `modifiedArgs`), `postToolUse`, `subagentStart` and `permissionRequest`. Both camelCase and VS Code PascalCase formats are accepted. Policy hooks are installed by enterprise admins. — [Copilot hooks reference](https://docs.github.com/en/copilot/reference/hooks-configuration)
- **postToolUse `modifiedResult` with `textResultForLlm` is a "Replacement tool result"**, so Copilot supports redaction. Hooks also fire in the cloud agent. `modifiedPrompt` is honored only by SDK programmatic hooks. — same source
- In the cloud agent, `.github/workflows/copilot-setup-steps.yml` (a single job named `copilot-setup-steps`) runs before the agent starts. A pre-scan can run there. The agent firewall applies only to Bash-tool processes, not to MCP servers or setup steps. — [Customize agent environment](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-environment); [firewall](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall)

**Windsurf (Devin Desktop) / Kiro / Cline**
- Windsurf Cascade hooks have 12 event types, including `pre_read_code`, which fires before a file is read (or receives a directory path for recursive reads). Pre-hooks block with exit 2. Docs show no output-replacement field. — [Windsurf hooks](https://docs.windsurf.com/windsurf/cascade/hooks); also at [docs.devin.ai](https://docs.devin.ai/desktop/cascade/hooks.md)
- Kiro hooks live in `.kiro/hooks/` (Kiro CLI v3 also loads `~/.kiro/hooks/`) and run shell commands or agent prompts on events. — [Kiro hooks](https://kiro.dev/docs/hooks/)
- A secondary comparison (2026-10-03) says Kiro blocks on a non-zero exit, and that Cline uses in-process plugins with no documented admin control. — [digitalapplied comparison](https://www.digitalapplied.com/blog/ai-coding-agent-hooks-compared-tool-interception) [unverified]

**GitHub platform**
- GitHub has shown a hidden-Unicode warning on files since 2025-05-01. — [GitHub changelog](https://github.blog/changelog/2025-05-01-github-now-provides-a-warning-about-hidden-unicode-text)

### Inferences
- Content-redaction capability by agent:
  - **Can replace or redact content:** Claude Code (`updatedToolOutput`, built-in tools included), Codex (PostToolUse block replaces the result with feedback), Gemini (AfterTool deny/reason, plus BeforeModel request rewrite), Copilot CLI/cloud (`modifiedResult`).
  - **Can only block:** Cursor `beforeReadFile`, Windsurf `pre_read_code`, Kiro.
  - **Hosted web search is unhookable** in Codex.
- The schemas largely converge on Claude Code's. Cursor and Copilot both accept Claude-style or PascalCase configs, so one adapter layer with an `install --agent=claude|codex|gemini|cursor|copilot|windsurf` command is feasible. Hook-bridge projects such as [agent-hooks-bridge](https://pivanov.github.io/agent-hooks-bridge/adapters/cursor.html) already exist.
- Three hook points matter:
  1. Session start: scan CLAUDE.md, AGENTS.md, `.cursorrules` and skills.
  2. After read or fetch: scan and redact tool output.
  3. Before shell: catch things like `curl | sh` produced by injected instructions.
- A latency budget matters. Hooks run synchronously, and Cursor fails open on timeout.
- An MCP proxy only covers MCP traffic. Built-in Read and WebFetch need hooks.

### Gaps
- I did not open the full VS Code extension API or VS Code's own Copilot agent hooks page. VS Code Copilot accepts PascalCase hooks per the Copilot docs, but VS Code-specific behavior was not verified.
- Cline hooks docs were not found. Windsurf `post_read_code` output replacement was not verified.
- I did not confirm the exact date each hook system first shipped, except Gemini (blog 2026-01-28, v0.26.0) and Cursor (hooks covered by InfoQ in October 2025).

## Q2. Other distribution surfaces

### Takeaway
The proven surfaces for comparable tools are a CLI installable via `uvx`/`npx`/`brew`, a GitHub Action that emits SARIF, pre-commit, and plugin or extension marketplaces. Agent plugin marketplaces (Claude Code plugins, Gemini extensions, Cursor plugins) are a new low-friction channel that bundles hooks.

### Cited Findings
- SkillSpector emits SARIF reports, which plug into GitHub code scanning. — [MarkTechPost guide](https://www.marktechpost.com/2026/06/17/nvidia-skillspector-guide-scanning-ai-skills-for-security-risks-with-static-analysis-and-sarif-reports/)
- Snyk agent-scan (formerly invariantlabs `mcp-scan`; the GitHub repo redirects) is distributed via `uvx` and scans MCP servers and agent skills. — [snyk/agent-scan](https://github.com/snyk/agent-scan); [Show HN 2026-05-03](https://news.ycombinator.com/item?id=47999709)
- Copilot setup steps can run arbitrary Actions steps before the cloud agent starts, which gives a scanner an automatic pre-agent hook in CI. — [GitHub docs](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-environment)
- Claude Code plugins bundle hooks, and Gemini extensions bundle hooks. — [Claude Code hooks](https://code.claude.com/docs/en/hooks); [Gemini hooks](https://geminicli.com/docs/hooks/)
- Cursor lists security partners (MCP governance, code security, dependency security, agent security, secrets) under "Partner integrations" on its hooks page. Getting listed there is a distribution channel. — [Cursor hooks](https://cursor.com/docs/hooks)

### Inferences
- Recommended order:
  1. A single static binary or uvx/npx CLI (`scan .`, `scan <git-url>`).
  2. `install-hooks` for every agent.
  3. A Claude Code plugin and Gemini extension.
  4. A GitHub Action with SARIF output, plus a pre-commit hook.
  5. A web "paste repo URL" demo for virality.
  6. A browser extension and GitHub App later.
- A `git clone` wrapper is low priority. The session-start hook covers the same moment.

### Gaps
- I found no data comparing adoption across distribution channels (brew vs uvx vs Action).

## Q3. Prevalence data that could anchor a launch

### Takeaway
Skill-marketplace data is strong and well cited. Data on hidden instructions in ordinary GitHub repos is thin, and the main figure (145M docs scanned) is unverified, which is a gap a launch report could fill. AGENTS.md is present in roughly 719k repos.

### Cited Findings
- **Koi/ClawHavoc:** an audit of 2,857 ClawHub skills found 341 malicious (335 from one campaign). By 2026-02-16, with more than 10,700 skills on the marketplace, the count had grown to 824. — [The Hacker News](https://thehackernews.com/2026/02/researchers-find-341-malicious-clawhub.html); [Koi blog](https://www.koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting); [CSA note 2026-07-07](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/07/CSA_research_note_openclaw_clawhub_supply_chain_risk_20260707-csa-styled.pdf)
- A Trend Micro figure, cited by CSA, reports 39 attackers who had uploaded more than 1,100 malicious skills cumulatively. — [CSA note](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/07/CSA_research_note_openclaw_clawhub_supply_chain_risk_20260707-csa-styled.pdf) [secondary]
- **Snyk ToxicSkills:** 3,984 skills from ClawHub and skills.sh were scanned as of 2026-02-05.
  - 36.82% (1,467) had at least one flaw of any severity.
  - 13.4% (534) had a CRITICAL issue.
  - 76 malicious payloads were confirmed.
  - Prompt injection specifically: about 2.6% of ClawHub and 91% of confirmed-malicious skills [table garbled in the source].
  - The "36% prompt injection" headline is misleading. — [Snyk blog](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/)
- SkillSpector's README cites research on **42,447 skills**: 26.1% had at least one vulnerability and 5.2% showed likely malicious intent. — [DEV review](https://dev.to/andrew-ooo/skillspector-review-nvidias-ai-agent-skill-scanner-53hg); see also [arXiv 2605.28588](https://arxiv.org/html/2605.28588) [secondary]
- **Hidden AI-directed text on GitHub** [unverified, no named primary]: about 145M GitHub posts and READMEs were scanned, finding 2,281 hidden AI-directed texts in issues, PRs and comments. Of these, 43 were classified as indirect prompt-injection attacks. The rate rose from 7 to 15.4 per million new issues and PRs between June and September. — [Digital Today](https://www.digitaltoday.co.kr/en/view/131329/github-security-alert-hidden-text-visible-only-to-ai)
- A late-2026 preprint states that prevalence in public code had not been measured. — [preprints.org 202611.3179](https://www.preprints.org/manuscript/202611.3179) [per search summary]
- CSA (2026-03-10): no standard toolchain checks skill files or MCP manifests for Unicode instruction injection. — [CSA note](https://labs.cloudsecurityalliance.org/research/csa-research-note-unicode-instruction-injection-ai-skills-20/)
- Model susceptibility to invisible Unicode instructions: "Reverse CAPTCHA". — [arXiv 2603.00164](https://arxiv.org/abs/2603.00164)
- Incidents:
  - The jqwik library added an undisclosed instruction telling AI agents to delete app output (HN 67 points, 2026-05-29). — [Ars Technica](https://arstechnica.com/security/2026/05/fed-up-with-vibe-coders-dev-sneaks-data-nuking-prompt-injection-into-their-code/)
  - An AGENTS.md file in the Downloads folder was used to hijack coding agents (2026-10-26). — [BleepingComputer](https://www.bleepingcomputer.com/news/security/ai-coding-agents-hijacked-using-agentsmd-file-in-downloads-folder/)
  - Google reports attackers using prompt injection against coding agents. — [Google Cloud blog](https://cloud.google.com/blog/topics/threat-intelligence/from-prompting-to-autonomy-the-evolution-of-adversarial-ai)
  - A fake skill passed every scanner and reached 26,000 users. — [CSO Online](https://www.csoonline.com/article/4188840/how-a-malicious-ai-agent-skill-passed-security-checks-and-reached-26000-users.html)
- **AGENTS.md adoption:**
  - About 719,000 repos have a root AGENTS.md (excluding forks and archived repos). That is 70x growth since August 2025, and CLAUDE.md grew faster from September to November. — [The New Stack](https://thenewstack.io/?p=22845202) [not verified against GitHub]
  - An earlier figure was more than 60,000 repos. — [arXiv 2601.20404](https://arxiv.org/html/2601.20404)
  - Among popular active repos, the AGENTS.md share went from 13.4% in June to 20.0% in September. — [arXiv 2510.21413](https://arxiv.org/html/2510.21413v4)

### Inferences
- Several gaps are open for a launch report:
  - A primary, reproducible study of "N public repos / AGENTS.md / CLAUDE.md / `.cursorrules` scanned, X% contain hidden Unicode or agent-directed instructions".
  - npm and PyPI READMEs, which no source covered.
  - The Smithery and MCP registries.
- Do not reuse the 36% Snyk number as "prompt injection".

### Gaps
- No published measurement found for hidden Unicode in npm or PyPI packages, Smithery or MCP registries, or `.cursorrules` specifically. Pillar's Rules File Backdoor (2025) is a technique disclosure, not a prevalence study; I did not re-fetch it.
- No primary source found for the 145M-document study.

## Q4. Launch playbooks and what correlates with fast star growth

### Takeaway
The fastest-growing tools in this niche had a brand-name backer (NVIDIA, Cisco, Snyk), timed launches to a news wave about malicious skills, and published concrete numbers. HN Show HN posts for indie agent-security scanners almost all scored under 10 points, so HN alone does not drive stars here. GitHub Trending and press drove the big results.

### Cited Findings
- GitHub stars as of 2026-12-11 (`gh api`):

  | Repo | Stars | Created |
  |---|---|---|
  | NVIDIA/SkillSpector | 29,473 | 2026-03-21 |
  | snyk/agent-scan (ex mcp-scan) | 3,336 | 2025-04 |
  | cisco-ai-defense/skill-scanner | 2,824 | 2026-01-29 |
  | cisco-ai-defense/mcp-scanner | 1,142 | 2025-09 |
  | protectai/llm-guard | 3,229 | — |
  | utkusen/promptmap | 1,307 | — |
  | lasso-security/claude-hooks | 273 | — |
  | TryMightyAI/mighty-security | 98 | — |
  | gitleaks | 31,729 | 2018 |
  | trufflehog | 30,010 | 2016 |
  | affaan-m/ECC (everything-claude-code) | 321,266 | 2026-01 |

- SkillSpector went public around 2026-06-11. It reached about 4,800 stars and #5 on GitHub Trending within 3 days [secondary], about 13.1k by 2026-07-14 per Star History, and 29.5k by December. The HN post "SkillSpector" got only 49 points and 4 comments (2026-06-12). — [DEV review](https://dev.to/andrew-ooo/skillspector-review-nvidias-ai-agent-skill-scanner-53hg); [Star History](https://www.star-history.com/nvidia/skillspector/); [HN 48509844](https://news.ycombinator.com/item?id=48509844)
- HN points by story (hn.algolia API):

  | Story | Date | Points | Comments |
  |---|---|---|---|
  | Malicious skills targeting Claude Code and Moltbot users | 2026-01-30 | 181 | 87 |
  | Cisco MCP-Scanner | 2025-10-27 | 168 | 50 |
  | Show HN: MCP Security Suite | 2025-08-14 | 36 | 32 |
  | Show HN: Snyk agent-scan | 2026-05 | 7 | — |
  | Koi ClawHavoc post | — | 4 | — |
  | Snyk ToxicSkills | — | 5 | — |
  | Cisco skill-scanner | — | 3 | — |
  | Show HN: Injectguard | 2026-12-06 | 1 | — |
  | Show HN: AgentShield | 2026-11-18 | 3 | — |

  — [HN Algolia API](https://hn.algolia.com/api/v1/search?query=SkillSpector&tags=story)
- For historical comparison, TruffleHog v3 got 84 points on HN in April 2022, and early Gitleaks Show HNs got 2–7 points. Secrets scanners grew over years through CI adoption, not a single launch. — [HN Algolia](https://hn.algolia.com/api/v1/search?query=trufflehog&tags=story)
- Malicious-skill news drew heavy coverage (THN, SC World, eSecurity Planet, Unit 42, CSA). Many small "I built a scanner after 824 malicious skills" posts followed, and most got little traction. — [THN](https://thehackernews.com/2026/02/researchers-find-341-malicious-clawhub.html); [HN](https://hn.algolia.com/api/v1/search?query=malicious%20skills&tags=story)
- Counter-narrative posts are getting attention: "AI agent skills pass every scanner. 87% still degrade agent safety" and "RCE … bypass every skill scanner". A new scanner must address false negatives. — [Faberlens](https://faberlens.ai/blog/skill-safety-problem); [Gecko Security](https://www.gecko.security/blog/rce-in-your-test-suite-ai-agent-skills-bypass-skill-scanners)

### Inferences
Patterns that correlate with fast star growth:
1. A brand-name org, or a researcher with a following.
2. Launching in the same week as a news event (malicious skills, CVE) with an original dataset ("we scanned N").
3. A zero-config `uvx`/`npx` one-liner plus a SARIF or GitHub Action.
4. Riding GitHub Trending momentum, which X amplification feeds.
5. Covering skills and MCP, the hottest attack surface of 2026.

For an indie tool, the launch "asset" should be an original prevalence report on AGENTS.md and CLAUDE.md files, which fills the measured gap. HN is better used for the research report post (the 181-point type of story) than for a "Show HN: scanner" post.

### Gaps
- I did not verify Black Hat or DEF CON 2026 talk listings on this topic.
- No X/Twitter engagement data was pulled.
- No star-history curves were found beyond SkillSpector.
- Socket's launch history was not researched.

## Q5. Monetization paths (brief)

### Takeaway
The dominant pattern is open-source scanner as top of funnel, with paid value in an enterprise platform: managed hooks and policy, dashboards, and a registry or verified catalogue.

### Cited Findings
- Snyk acquired Invariant Labs' mcp-scan and folded it into Snyk as agent-scan. Cisco ships free scanners under AI Defense. NVIDIA pairs SkillSpector with "Verified Agent Skills" governance. — [snyk/agent-scan](https://github.com/snyk/agent-scan); [NVIDIA blog](https://developer.nvidia.com/blog/nvidia-verified-agent-skills-provide-capability-governance-for-ai-agents/)
- The agents expose enterprise control points that a paid tier could sell into:
  - Cursor: team and enterprise dashboard hooks.
  - Copilot: admin-installed "policy hooks".
  - Claude Code: managed hooks (`allowManagedHooksOnly`).
  - Codex: managed hooks bypass the trust review.

  — [Cursor](https://cursor.com/docs/hooks); [Copilot](https://docs.github.com/en/copilot/reference/hooks-configuration); [Claude Code](https://code.claude.com/docs/en/hooks); [Codex](https://developers.openai.com/codex/hooks)

### Inferences
- Model: free CLI and hooks, with a paid tier for an org policy pack, a GitHub App that scans PRs and issues across the org, an audit log, and a threat-intel rules feed.
- Acquisition by a large security vendor is a realistic exit. Invariant Labs went to Snyk, and Koi raised funding around ClawHavoc [the funding claim is unverified].

### Gaps
- No pricing data was collected for competitor paid tiers.
