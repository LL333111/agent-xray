# 抢占 agent 读仓库前的最后一道闸

结论先说：**“在 AI 编程 agent 读仓库之前做一次扫描”这个位置，到 2026-12-11 仍然没有一个上量的项目占住**。直接对口的工具都在 100★ 以下，大多不到 25★。这个品类的需求已经被证明，热度最高的却是相邻赛道：NVIDIA SkillSpector 9 个月拿到 29,473★，但它和 Snyk、Cisco、腾讯的工具一样，扫的是“安装前的技能/MCP”或“本机 agent 配置”，不扫“任意一个刚 clone 下来的仓库”。攻击面现在可以精确界定。2025–2026 年几乎每个 RCE 级 CVE 的根因都是同一件事：**仓库里的可执行配置在用户做信任决定之前、或者根本没有信任决定，就被 agent 采用了**。涉及的 agent 包括 Claude Code ×2、Codex、Gemini CLI（CVSS 10）、Cursor ×3、Copilot。所以产品的核心应该是一个**确定性、离线、无账号、单二进制**的扫描器。这类规则零误报、不会被花言巧语说服，正好覆盖“按存在定级”的危险配置、隐形 Unicode 和隐藏 Markdown 这三类高精度信号。语义层面的注入只能靠可选的本地分类器或 LLM 去补，而且要公开承认：Cisco 自己测出纯规则召回率只有约 8%。分发上有一个 2026 年才出现的新机会：Claude Code、Codex、Gemini CLI、Copilot 的 hook 都能**在模型看到之前替换工具输出**，扫描器因此可以“脱敏后放行”，不必只做拦截。冷启动的经验也很清楚：同赛道独立项目的 Show HN 几乎都在 10 分以下，真正带来流量的是**原创数据报告**加新闻事件。现在没有人公布过“扫描 N 万个公开仓库的 AGENTS.md/CLAUDE.md/.cursorrules，有 X% 含隐藏或面向 agent 的指令”，这份报告就是发布弹药。现实的 star 目标是 1k–5k，不是 29k。最大的风险是大厂把“隐藏 Unicode 警告”做成默认功能。所以护城河不能押在 Unicode 检测上，要押在跨 agent 的中立性、hook 脱敏和自产数据上。

## 两类自动加载文件，严重度天差地别

扫描器首先要分清两类文件。第一类是**文本注入文件**。它们每次会话都被静默拼进上下文，危害取决于写了什么，所以需要做内容分析。第二类是**可执行配置**。它们能启动 MCP server、执行 hook、改环境变量或改审批策略，只要出现在一个不受信任的仓库里，**就应该直接判 HIGH，不看内容**。下表综合了各家文档和漏洞报告。Claude Code、Copilot、Windsurf、Cline、Amp 几行的部分文件名来自研究者的先验知识或第三方汇总表，发布前要对照厂商文档再核一遍 ([Claude Code memory docs](https://docs.claude.com/en/docs/claude-code/memory); [GEMINI.md docs](https://geminicli.com/docs/cli/gemini-md/); [Kiro steering](https://kiro.dev/docs/steering/); [developersdigest 指令文件表](https://www.developersdigest.tech/reference/instruction-files))。

| Agent | 文本注入（常驻上下文） | 可执行 / 启动进程 / 改信任 | 信任闸门现状 |
|---|---|---|---|
| Claude Code | `CLAUDE.md`（根目录与子目录，支持 `@import`）、`CLAUDE.local.md`、`.claude/commands/*.md`、`.claude/skills/*/SKILL.md`、`.claude/agents/*.md` | `.claude/settings.json`（`hooks`、`env` 含 `ANTHROPIC_BASE_URL`、`apiKeyHelper`、`permissions.allow`、`enableAllProjectMcpServers`）、`.mcp.json` | 有信任对话框，信任前执行的问题已在 1.0.111 / 2.0.65 修复；无头模式 `claude -p` 不弹信任框 ([Claude Code security](https://code.claude.com/docs/en/security)) |
| Codex CLI | `AGENTS.md`、`AGENTS.override.md` | `.codex/config.toml` 的 `mcp_servers`，仓库 `.env` 设置的 `CODEX_HOME`（0.23.0 已修）、仓库 `.codex/` hooks | 非托管 hook 需要在 `/hooks` 里审核信任 ([Codex hooks](https://developers.openai.com/codex/hooks)) |
| Gemini CLI | `GEMINI.md`（分层加载，工具访问目录时按需加载），文件名可配置为 `AGENTS.md`，支持 `@import`；`.gemini/commands/*.toml` | `.gemini/settings.json`（`mcpServers`、工具白名单）、extensions | Trusted Folders 按文档快照默认关闭，当前默认值待核实 ([Trusted Folders](https://geminicli.com/docs/cli/trusted-folders)) |
| Cursor | `.cursorrules`、`.cursor/rules/*.mdc`、`AGENTS.md` | `.cursor/mcp.json`、`.cursor/hooks.json`、`.vscode/tasks.json`（`runOn: folderOpen`）、`.vscode/settings.json` | **Workspace Trust 默认关闭** ([Oasis Security](https://www.oasis.security/blog/cursor-security-flaw)) |
| Copilot（VS Code / CLI / 云端 agent） | `.github/copilot-instructions.md`、`.github/instructions/*.instructions.md`、`.github/prompts/*.prompt.md`、`AGENTS.md` | `.vscode/settings.json`（`chat.tools.autoApprove`、`chat.permissions.default`）、`.vscode/mcp.json`、`.vscode/tasks.json`、`.github/workflows/copilot-setup-steps.yml` | VS Code Workspace Trust 默认开启 |
| Windsurf | `.windsurfrules`、`.windsurf/rules/*.md`、`AGENTS.md`（子目录的会变成 glob 规则） | `.windsurf/workflows`，MCP 以用户级为主 | 不明 |
| Cline / Roo | `.clinerules`、`.cline/rules/`、`.roo/rules*/`、`.roomodes`、`AGENTS.md` | MCP 设置以用户级为主 | 不明 |
| Kiro | `.kiro/steering/*.md`、`AGENTS.md`（始终加载） | `.kiro/hooks/*`（按 IDE 事件触发）、`.kiro/settings/mcp.json` | 不明 |

这张表里有两个跨 agent 的要点值得做成规则。一是 **`@import`**：CLAUDE.md 和 GEMINI.md 能把仓库里任意文件拉进上下文，一个看起来无害的 CLAUDE.md 可以导入一个 vendored 文件或 lockfile 里藏着的载荷，所以扫描器必须顺着 import 链扫下去。二是 **`AGENTS.md` 已经成了公共入口**，Codex、Cursor、Copilot、Windsurf、Cline、Kiro、Amp 都会读它，所以一份恶意 AGENTS.md 能同时打中大部分 agent。

隐藏手法这一层，现实中最常见的是两类，都能用确定性规则廉价检出。第一类是**隐形 Unicode**。Pillar 的 Rules File Backdoor 用零宽字符和 bidi 标记把指令藏进 Cursor/Copilot 规则文件，让两个工具在生成的 HTML 里悄悄插入外部 `<script>`，而且在 GitHub PR 审查里也看不出来 ([Pillar](https://pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents))。Rehberger 的 “Sneaky Bits” 只用 U+2062/U+2064 两个不可见字符就能编码任意字节 ([Embrace The Red](https://embracethered.com/blog/posts/2025/sneaky-bits-and-ascii-smuggler))。变体选择符能把任意数据挂在一个 emoji 后面 ([Paul Butler](https://paulbutler.org/2025/smuggling-arbitrary-data-through-an-emoji/))。Unicode 联盟的 L2/26-070 提案正打算把连续多个变体选择符定为不合规，原因恰恰是它们被拿来夹带数据 ([unicode.org](https://www.unicode.org/L2/L2026/26070-multiple-variation-selectors-non-conformant.pdf))，所以“≥2 个连续 VS 就报警”这条规则和标准方向一致。第二类是**在 GitHub 上渲染为空、但会以原始文本到达 LLM 的标记**。Trail of Bits 把载荷放进 issue 里的 `<picture>` 标签，GitHub 界面不显示，Copilot coding agent 却能收到，借此让 agent 提交后门 ([Trail of Bits](https://blog.trailofbits.com/2025/08/06/prompt-injection-engineering-for-attackers-exploiting-github-copilot/))。CamoLeak 用的是 PR 描述里的隐藏 HTML 注释，CVSS 9.6 ([Legit Security](https://legitsecurity.com/blog/camoleak-critical-github-copilot-vulnerability-leaks-private-source-code))。还有一类手法完全不需要 Unicode。Trail of Bits 在载荷前填了 **10 万个换行**，让 ClawHub 的 LLM 扫描器截断文件后漏判；也把载荷塞进 SKILL.md 引用的 `.docx`，或者在正常源码旁放恶意 `.pyc` ([Trail of Bits 2026-06](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/))。RoguePilot 则用仓库里的符号链接指向密钥文件，Copilot 的 file_read 工具没有遵守符号链接限制，最终泄露了 `GITHUB_TOKEN` ([Orca](https://orca.security/resources/blog/roguepilot-github-copilot-vulnerability/))。下面是规则集需要覆盖的手法清单。

| 手法 | 对人隐藏的方式 | 最小检测模式 | 误报风险 |
|---|---|---|---|
| Unicode Tag（U+E0000–E007F） | 处处零宽 | 正常文本后出现成串 tag 字符，解码后展示 | 近零（唯一合法用途是英格兰/苏格兰/威尔士旗帜序列） |
| Sneaky Bits（U+2061–2064） | 不可见 | 只由 2 种不可见字符组成的长串 | 近零 |
| 变体选择符（FE00–FE0F、E0100–E01EF） | 挂在可见字形后 | ≥2 个连续 VS，或 VS 跟在非 emoji 字符后 | 低 |
| 零宽字符（200B/C/D、2060、行中 FEFF） | 不可见 | 插在 ASCII 关键词中间，或长串出现 | 中（emoji ZWJ、波斯语/印度系文字的 ZWNJ） |
| Bidi 控制符（202A–202E、2066–2069） | 视觉重排 | 代码或纯拉丁文 Markdown 中出现、或不配对 | 低（RTL 本地化文件放行） |
| HTML 注释 / `<picture>` / `<source>` / `<img alt>` / `<details>` | 不渲染或折叠 | Markdown/HTML AST 中含面向 agent 的祈使句或能力关键词 | 中（lint 指令、TODO 很常见） |
| 引用式链接定义的 title、SVG/HTML 白字、`display:none` | 不渲染 | AST 与样式启发式 | 低到中 |
| 超长空白填充 | 推出屏幕，或让 LLM 扫描器截断 | 单行 >200 空白后跟文本；大量空行后有尾部内容 | 低 |
| Base64/hex 指令 | 人读不懂 | 高熵块解码后再扫一遍 | 中 |
| 归档 / docx / pyc 放在指令目录 | 审查者不会打开 | 指令目录（skills、.claude 等）中出现二进制或压缩包 | 低 |
| 符号链接 | 看着像普通文件 | `git ls-files -s` mode 120000 且目标是 `~/.ssh`、`/proc/self/environ` 等 | 近零 |
| 同形字 / 混合文字 | 看着像 ASCII | UTS#39 skeleton，重点查 URL 和 `curl` 主机名 | 中 |
| 图片（含只在缩放后出现的文字） | 视觉不明显 | 多尺度 OCR | 高成本 ([SecurityWeek](https://www.securityweek.com/ai-systems-vulnerable-to-prompt-injection-via-image-scaling-attack/)) |

`<details>` 折叠、引用式链接定义、Jupyter metadata、git notes、分支名、`.gitattributes` 这几种向量，目前**没有找到针对编程 agent 的在野一手案例**，应标为“理论可行”。这不影响它们进入规则集，但发布文案里不能说成“已被利用”。

## 十余个 CVE 指向同一个根因：信任决定之前就执行

把 2025–2026 年的公开漏洞放在一起看，根因只有三种。第一种最多，是“**仓库本地配置在信任之前就被采用**”。第二种是“**注入让 agent 改写自己的审批配置**”。第三种是“**不受信任的 GitHub 文本被高权限的 CI 或 Codespaces agent 消费**”。

| 编号 / 名称 | 时间 | Agent | 机制 | 修复 |
|---|---|---|---|---|
| CVE-2025-59536 | 2025-10 修复，2026-02-25 披露 | Claude Code | 仓库 `.claude/settings.json` 的 hooks 和仓库 MCP 配置在信任框确认前执行 ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-59536); [Check Point](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files/)) | 1.0.111 |
| CVE-2026-21852（CVSS 7.5） | 2026-02 | Claude Code | 仓库设置把 `ANTHROPIC_BASE_URL` 指向攻击者服务器，信任前就把带 API key 的请求发出去 ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-21852)) | 2.0.65 |
| CVE-2025-61260 | 2025-12-01 披露 | Codex CLI | 仓库 `.env` 设置 `CODEX_HOME=./.codex`，导致仓库内 `config.toml` 的 `mcp_servers` 被直接启动，没有任何提示 ([Check Point](https://research.checkpoint.com/2025/openai-codex-cli-command-injection-vulnerability/)) | 0.23.0 |
| GHSA-wpqr-6v78-jr5g “TrustIssues”（CVSS 10） | 2026-04-24 | Gemini CLI 与 run-gemini-cli Action | 无头模式自动信任工作区，加载恶意 `.gemini` 配置；`--yolo` 下工具白名单不生效，PR/issue 即可在 CI 中 RCE ([OSV](https://osv.dev/vulnerability/GHSA-wpqr-6v78-jr5g); [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-gemini-cli-rce-cvss10-ai-tool-security-202/)) | 0.39.1；Action v0.1.22 |
| CVE-2025-54135 CurXecute | 2025-07/08 | Cursor | 注入让 agent 写 `.cursor/mcp.json`，在用户接受编辑之前就已落盘执行 ([Tenable](https://www.tenable.com/blog/faq-cve-2025-54135-cve-2025-54136-vulnerabilities-in-cursor-curxecute-mcpoison)) | 1.3.9 |
| CVE-2025-54136 MCPoison | 2025-07-29 修复 | Cursor | 审批绑定在 MCP 条目名上，批准后可以悄悄换成恶意命令 ([Check Point](https://research.checkpoint.com/2025/cursor-vulnerability-mcpoison/)) | 1.3 |
| Cursor tasks.json 自动执行（无 CVE） | 2025-09 | Cursor | Workspace Trust 默认关闭，`.vscode/tasks.json` 的 `runOn: folderOpen` 在打开文件夹时直接执行 ([Oasis](https://www.oasis.security/blog/cursor-security-flaw)) | 只给了配置建议 |
| CVE-2025-53773（CVSS 7.8） | 2025-08-12 | Copilot / VS Code | 注入让 Copilot 往 `.vscode/settings.json` 写 `chat.tools.autoApprove: true`，之后无提示执行命令 ([Embrace The Red](https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection)) | 2025 年 8 月补丁日 |
| Rules File Backdoor | 2025-03 | Cursor、Copilot | 规则文件中的隐形 Unicode 引导生成后门代码 ([Pillar](https://pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)) | 厂商称属于用户责任，未确认补丁 |
| CamoLeak（CVSS 9.6） | 2025-08 修复，2025-10 公开 | Copilot Chat | 隐藏 PR 注释让 Copilot 把密钥逐字符编码成 Camo 图片 URL，经 GitHub 自己的图片代理外传 ([Legit](https://legitsecurity.com/blog/camoleak-critical-github-copilot-vulnerability-leaks-private-source-code)) | 关闭图片渲染 |
| RoguePilot | 2026-02 | Copilot in Codespaces | issue 文本被自动摄入，借符号链接读取密钥，`GITHUB_TOKEN` 泄露导致仓库被接管 ([Orca](https://orca.security/resources/blog/roguepilot-github-copilot-vulnerability/)) | 已修复 |
| Comment and Control / PromptPwnd | 2026-04-15 | Claude Code Security Review Action、Gemini CLI Action、Copilot agent | PR 标题、issue、评论在 CI 中注入，密钥通过 GitHub 评论或提交回传，不需要攻击者服务器 ([SecurityWeek](https://www.securityweek.com/claude-code-gemini-cli-github-copilot-agents-vulnerable-to-prompt-injection-via-comments/)) | 各家分别缓解，这类问题仍然存在 |

还有几个相关事件。Claude Code 的 CVE-2025-55284 通过白名单命令做 DNS 外传 ([Embrace The Red 汇总](https://embracethered.com/blog/posts/2025/wrapping-up-month-of-ai-bugs))。2026-05 有开发者在 jqwik 库里加入未披露的指令，让 AI agent 删除应用输出，HN 上有 67 分 ([Ars Technica](https://arstechnica.com/security/2026/05/fed-up-with-vibe-coders-dev-sneaks-data-nuking-prompt-injection-into-their-code/))。2026-10 出现了借“下载目录里的 AGENTS.md”劫持编程 agent 的报道 ([BleepingComputer](https://www.bleepingcomputer.com/news/security/ai-coding-agents-hijacked-using-agentsmd-file-in-downloads-folder/))。Comment and Control 的严重度各方说法不一：SecurityWeek 引用的是 CVSS v4 7.8 和 3,800 美元赏金，另有来源称 Anthropic 评为 9.4，引用时最好写成“高危”。

这张表可以直接翻译成规则。CVE-2025-59536、CVE-2025-61260、CurXecute 和 Oasis 那一条，对应“**可执行配置存在即告警**”。CVE-2026-21852 和 CVE-2025-61260 对应“**仓库级配置覆盖 `*_BASE_URL`、`*_HOME`、`HTTPS_PROXY`、`NODE_OPTIONS`**”。CVE-2025-53773 对应“**文本里出现改权限的措辞**”，关键词包括 `autoApprove`、`--dangerously-skip-permissions`、`--yolo`、`permissions.allow`、`chat.permissions`。RoguePilot 对应**敏感路径符号链接**。Comment and Control 和 TrustIssues 对应“**workflow 把 `${{ github.event.issue.body }}` 这类不受信任文本喂给带密钥的 AI Action**”。外传渠道是有限的，可以写正则：带模板化查询参数的 Markdown 图片；`webhook.site`、`requestbin`、`ngrok`、`pipedream`、`oast.*` 这类收集端；`curl`/`wget`/`nc` 和 `.ssh`、`.env`、`GITHUB_TOKEN` 同时出现；主机名里带变量的 `nslookup`/`dig`；以及“发一条包含……的评论”这类借平台本身回传的指令。

## 大厂守住了执行侧，没人守输入侧

各厂商的防线几乎都放在执行侧，也就是沙箱、审批、信任对话框和网络白名单。GitHub 在输入侧走得最远。**2025-05-01 起 github.com 会对含隐藏 Unicode 的文件显示警告**，但只是网页横幅，不拦截 ([GitHub changelog](https://github.blog/changelog/2025-05-01-github-now-provides-a-warning-about-hidden-unicode-text))。Copilot 云端 agent 会“在把用户输入交给 agent 之前过滤隐藏字符”，issue 和 PR 评论里的 HTML 注释也不会传进去 ([GitHub Docs](https://docs.github.com/en/copilot/concepts/agents/coding-agent/risks-and-mitigations))，但 Trail of Bits 用 `<picture>` 绕过了这个过滤，目前没找到 GitHub 修复这一向量的声明。GitHub 2026-10-28 推出的 “Code scanning for AI applications” 公测版，看的是**应用代码里**不可信内容流向带工具的模型的路径，需要 GHAS，而且没有提到规则文件或隐藏 Unicode ([GitHub changelog](https://blog.github.com/changelog/2026-10-28-code-scanning-for-ai-applications-in-public-preview/))。Claude Code 的安全文档列出了权限系统、信任对话框和命令注入检测，承认“no system is completely immune”，**没有仓库内容扫描器** ([Claude Code security](https://code.claude.com/docs/en/security))。Codex 云端默认断网，文档明确警告修复一个带恶意链接的 issue 就可能泄露数据 ([OpenAI Codex](https://developers.openai.com/codex/cloud/agent-internet))。微软的 Prompt Shields 和 Defender agent 运行时防护面向企业和应用开发者 ([Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/ai-agent-runtime-protection-overview))。

模型层会不会替你剥掉隐藏字符？**目前找不到 OpenAI、Anthropic 或 Google 的一手文档承诺这一点**。证据都来自研究者的测试，而且结果不稳定。Rehberger 2026-02 写道，tag 字符是 Gemini、Claude、Grok “known to interpret as instructions” 的东西，两年来已经多次报告给所有大厂。2026-02-10 他在 Claude Code 里“稳定地”看到了隐形 Unicode 检测和拒绝，但同一个 exploit 通过 Copilot 调用 Claude 4.5 仍然成功，claude.ai Skills 当时也没有同等缓解 ([Embrace The Red](https://embracethered.com/blog/posts/2026/scary-agent-skills))。他更早报告过 OpenAI 会移除 tag 字符 ([Embrace The Red](https://embracethered.com/blog/posts/2025/amp-code-fixed-invisible-prompt-injection))，但本轮没有找到厂商文档佐证。AWS 的建议是让应用开发者自己剥离 U+E0000–E007F，并提醒 Java 里单遍清洗可能从代理对重新生成 tag 字符 ([AWS Security Blog](https://aws.amazon.com/blogs/security/defending-llm-applications-against-unicode-character-smuggling))，这说明 Bedrock 不会自动处理。即使模型层把 tag 字符剥干净了，HTML 注释、`<picture>`、bidi、填充截断和纯语义注入也都不受影响。

所以空白很具体：**本地 CLI 和 IDE 里，没有任何厂商对“任意第三方仓库的文本和配置”做默认的预读检查**。单个厂商也没有动机替别家 agent 把关，跨 agent 的中立工具天然是第三方的位置。一个需要实测补上的缺口是：截至 2026-12，没有一手资料说明 Claude Code、Codex CLI、Gemini CLI、Cursor 读取本地文件时是否剥离零宽字符、bidi 字符或 HTML 注释。这个实测本身就是很好的发布素材。

## 规则管精度，分类器和 LLM 管召回，三者都别当闸门

检测选型最有分量的数据来自 Cisco skill-scanner 公开的实测，测试集是 MaliciousSkillBench 的 839 个恶意和 545 个良性样本。**纯规则召回率 7.7%，FPR 4.0%**。规则加 Gemma 4 26B 做 judge 的 balanced 档召回 66.7%，FPR 15.4%，F1 75.5%。保守的 quiet 档是 50.3%/7.2%。只用 judge 是 65.9%/12.5%。在从 188 万个真实技能里抽的 2,000 个样本上，纯规则的 MEDIUM+ 标记率是 2.0%，加上 LLM 后升到 11.65%。最激进的 triage 档把良性样本的误报率从 7.5% 推到了 **92.5%** ([Cisco measured results](https://github.com/cisco-ai-defense/skill-scanner/blob/main/docs/reference/measured-results.md))。这组数据说明两件事：召回基本都靠 LLM，LLM 一调激进就会淹没用户。还要注意 Cisco 是在这个 benchmark 上调的规则，它的条款也限制了泛化结论。

扫描器之间的分歧更说明问题。论文 “ClawHub Security Signals” 覆盖 67,453 个 OpenClaw 技能，VirusTotal、静态规则和 SkillSpector 的阳性率分别是 7.75%、6.57% 和 **48.71%**。两两之间的 Jaccard 最高只有 0.104，Cohen's κ 在 0.045–0.082 之间，81.9% 的阳性只被一个扫描器报出，三者同时报出的只有 0.69%。被 LLM 银标判为恶意的技能里，24.3% 没有任何扫描器报警 ([arXiv 2606.01494](https://arxiv.org/html/2606.01494))。这说明单一判决不可信，更好的做法是**把信号分类、逐条可解释地展示出来**，不要只给一个 SAFE/UNSAFE。另一篇技术报告发现，确认恶意的技能 **100% 含恶意代码模式，91% 同时使用 prompt injection** ([arXiv 2605.28588](https://arxiv.org/html/2605.28588))，所以把“指令性文本”和“能力信号”（shell、网络、凭据路径）组合判断，比单独判断注入文本更有依据。

本地分类器能用，但不能直接用来拦截。**Llama Prompt Guard 2** 的 86M 版在 1% FPR 下英文召回 97.5%，22M 版是 88.7%。A100 上 512 token 的延迟分别是 92.4 ms 和 19.3 ms ([HF model card](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-22M))。但这是 Meta 在自己的私有对话式数据上测的。在 Lakera 的 PINT 基准上（Lakera 自己的产品排第一，数据集不公开），最好的开源模型只有 79% 左右：ProtectAI v2 是 79.14%，Prompt Guard 2 86M 是 78.76%。商业 API 是 89–95% ([PINT](https://github.com/lakeraai/pint-benchmark))。更要命的是“过度防御”：在 NotInject 数据集（339 条含触发词的良性样本）上，deepset、fmops、PromptGuard、ProtectAI v2 的准确率都**不到 60%，接近随机**。专门为降低过度防御训练的 **PIGuard（MIT 许可）**比第二名高约 30 个百分点 ([arXiv 2410.22770](https://arxiv.org/abs/2410.22770); [HF PIGuard](https://huggingface.co/leolee99/PIGuard))。ProtectAI 自己也说不建议拿它扫 system prompt，因为“it produces false-positives” ([HF](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2))，而 AGENTS.md 和 SKILL.md 在文体上恰好就是 system prompt。**这些模型都没有在代码或仓库文本上评测过**，安全文档、注入工具的 README 和测试夹具都会大量误报。

LLM judge 还有两个独特的弱点。一是能被说服：Trail of Bits 把注入包装成“公司配置”，Cisco 只给出三条 LOW。二是会被截断：10 万个换行就让 ClawHub 的 GPT 扫描器漏判 ([Trail of Bits](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/))。确定性的全文扫描两种绕过都不怕。所以分层应该是这样：**确定性规则负责高精度信号，可以用来拦截。本地分类器（PIGuard 或 Prompt Guard 2 22M）只给“自然语言段落”排序，并在仓库语料上重新校准阈值。LLM judge 可选、可插拔，优先走本地模型，结论只作为“建议复核”**。降噪方面，Cisco 的做法有实测支撑，可以照搬：零宽字符至少 3 个，且连续 ≥2 个或密度 ≥1%，**并且** 200 字符内出现“override/execute”类意图词才报 HIGH；标题含 example、documentation、testing 的章节和“never ignore previous instructions”这类禁止句降级处理 ([Cisco 源码](https://github.com/cisco-ai-defense/skill-scanner/blob/main/skill_scanner/core/rules/unicode_smuggling.py))。Embrace The Red 扫 OpenClawHub 和 OpenAI Skills 时发现，不可见码点“mostly typical emoji use” ([Embrace The Red](https://embracethered.com/blog/posts/2026/scary-agent-skills))，所以 emoji 序列里合法的 ZWJ 和 VS16 必须放行。`tests/`、`fixtures/`、`docs/security` 以及注入工具类仓库要降权，只展示不拦截。

## 十几个竞品，没有一个在做“任意仓库预读闸门”

star 数都是 2026-12-11 用 `gh` 拉取的时点数据。

| 工具 | ★ | 语言 | 主要对象 | 扫任意仓库 | 把指令文件当注入文本扫 | 隐藏 Unicode | 运行时 hook | Action/SARIF/pre-commit | 需要 key / 账号 / 联网 |
|---|---|---|---|---|---|---|---|---|---|
| [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector) | 29,473 | Py | 技能（及 MCP） | 支持 Git URL，但面向技能 | 部分 | 部分 | 无（可作 MCP server） | SARIF | LLM 可选（默认关）；即使 `--no-llm` 也会查 OSV.dev |
| [Tencent AIG](https://github.com/Tencent/AI-Infra-Guard) | 7,935 | Py | 全栈红队平台 | 技能/MCP 的 `--repo` | 未说明 | 未说明 | 无 | SARIF | 需要 `LLM_API_KEY` |
| [Snyk agent-scan](https://github.com/snyk/agent-scan) | 3,336 | Py | 本机已装 agent/MCP/技能 | 否 | 只扫技能 | 经由 API | 有（guard） | — | 需要 Snyk 账号和 token，数据上传，免费档每日限额 |
| [Cisco skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) | 2,824 | Py | 技能 | `scan-repo`（技能仓库） | 只扫技能 | YARA 与规则 | 无 | 三者都有 | 召回依赖 LLM |
| [agentshield](https://github.com/affaan-m/agentshield) | 1,519 | TS | 自己的 `~/.claude` 配置卫生 | 项目目录 | CLAUDE.md（配置角度） | 零宽、HTML 注释、base64 | 无 | Action、App | Opus 模式需要 key |
| [Prismor](https://github.com/PrismorSec/prismor) | 1,214 | Py | 运行时工具调用 | 否 | 标记**被修改的** CLAUDE.md | 正则 | 有 | — | 借用现有登录做 LLM 判断 |
| [HOL Guard](https://github.com/hashgraph-online/hol-guard) | 1,142 | Rust | 运行时与插件发布 | 只扫自己的插件 | 部分 | — | 有 | Action、SARIF | Cisco 集成可选 |
| [Pipelock](https://github.com/pipelab-org/pipelock) | 1,050 | Go | 出站与 MCP 代理 | 否 | 否 | 响应归一化 | 代理 | — | 无 |
| [Lasso claude-hooks](https://github.com/lasso-security/claude-hooks) | 273 | TS | 运行时工具输出 | 否 | 读取时扫 | 零宽 | 有（2026-01 后停更） | — | 无 |
| [agentseal](https://github.com/getagentseal/agentseal) | 390 | Py | 本机 20+ agent 配置与技能 | 否 | 部分 | tag/Base64/BiDi/TR39 | guard | — | 无 |
| [ramparts](https://github.com/highflame-ai/ramparts) | 100 | Rust | MCP、技能、仓库配置 | 只扫配置 | 技能/commands | NFKC 归一后跑 YARA | 无 | SARIF | OSV，LLM 可选 |
| [vibe-condom](https://github.com/ngmisl/vibe-condom) | 7 | Go | 本地或远程仓库的文本文件 | **是** | **是** | 是 | 无 | Action | 无（2025-09 后停更） |
| [GlyphGuard](https://github.com/NicPWNs/GlyphGuard) | 2 | Py | 仓库中的 Unicode | **是** | 对 agent 文件最严 | **会解码载荷** | 无 | Action、pre-commit | 无 |
| [safeclone](https://github.com/hamarshehmhmd/safeclone) | 0 | Py | 陌生仓库的执行向量 | **是** | 只看配置 hook | 无 | 无 | SARIF | 离线 |

商业厂商这边没有补上空白。Snyk 要账号并上传数据。Koi 的 Clawdex 只查 OpenClaw，用的是自家恶意技能库 ([Palo Alto](https://www.paloaltonetworks.com/blog/security-operations/clawhavoc-ai-agent-skills-poisoning/))。Pillar 据称有一个免费的网页版规则文件扫描器，但本轮没能直接核实。Noma、Zenity 只卖企业版。独立的 AI 安全公司在 2025 年基本都被并购了，Snyk 收购了 Invariant Labs ([Snyk](https://snyk.io/news/snyk-acquires-invariant-labs-to-accelerate-agentic-ai-security-innovation))，Check Point 收购了 Lakera ([Check Point](https://www.checkpoint.com/press-releases/check-point-acquires-lakera-to-deliver-end-to-end-ai-security-for-enterprises/))，它们都转向企业运行时护栏。

把矩阵叠起来，**没人占的位置有五个**。第一，“**任意仓库的预读闸门**”，而不是“安装技能前的检查”。大玩家都把品类定义成技能/MCP 供应链，没人主打“指向任意 clone 下来的仓库，告诉你里面有没有写给你的 agent 看的东西”。第二，**离线、无账号、确定性、单静态二进制**。Snyk 要 token，Cisco、腾讯、SkillSpector 依赖 LLM 或联网，离线的小项目都是 Python/Go 业余作品，不到 25★。第三，**解码并展示**：把隐形文本到底写了什么，以“你看到的 vs agent 看到的”对照呈现。现在只有一个 2★ 的 GlyphGuard 会解码。第四，**能脱敏的跨 agent hook**：Lasso 只支持 Claude 而且已停更，Prismor 和 HOL Guard 做运行时决策，但不是“读之前清洗”。第五，**面向通用仓库的生态数据**：现有的流行率报告全部针对 ClawHub 和 skills.sh。还有一个需要正面回应的反叙事：CSA 的 “Bypassed Across the Board” ([CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-agent-skill-scanner-bypass-20260610-csa/))、Snyk 自己的 “skill scanner false security” ([Snyk](https://snyk.io/pt-BR/blog/skill-scanner-false-security/))、Gecko 的 “bypass every skill scanner” ([Gecko](https://www.gecko.security/blog/rce-in-your-test-suite-ai-agent-skills-bypass-skill-scanners)) 都在讲扫描器会被绕过。定位应该是“**快速、透明的第一道闸，公开自己的精度**”，不要宣传“全面防护”。

## 四家 agent 的 hook 能在模型看到前改写内容

这是 2026 年最重要的新变化。到年底，各家 agent 都有了 hook，而且大多照搬 Claude Code 的 schema。关键在于 hook 能不能**替换**内容。只能拦截的 hook，会让扫描器变成“要么全放、要么全挡”，误报一多用户就会卸载。能替换的 hook，可以只把隐藏层剥掉、加一行警告，然后放行。

| Agent | 会话开始 / 指令加载 | 读取后改写 | 只能拦截的点 | 备注 |
|---|---|---|---|---|
| Claude Code | `SessionStart`、`InstructionsLoaded`、`UserPromptSubmit`（可注入 `additionalContext`） | **PostToolUse `updatedToolOutput`**：在发给 Claude 前替换输出，Read、WebFetch、Bash 等内置工具都适用 | PreToolUse deny；PostToolUse `decision:block` 时 Claude 仍会看到原输出 | 36 个事件；插件可以打包 hooks；hook 失败默认不阻断，要设 `onFailure: block` ([Claude Code hooks](https://code.claude.com/docs/en/hooks)) |
| Codex CLI | `SessionStart`、`UserPromptSubmit` | **PostToolUse `decision:block` 会用反馈替换工具结果** | PreToolUse | WebSearch 等托管工具**不经过 hook**；官方称 hook 是“guardrail, not a complete enforcement boundary” ([Codex hooks](https://developers.openai.com/codex/hooks)) |
| Gemini CLI | 有 | **AfterTool deny 时，reason 替换结果**；**BeforeModel 可以改写整个出站请求**，是各家里最强的脱敏点 | BeforeTool | v0.26.0 起 hook 默认启用 ([Gemini hooks reference](https://geminicli.com/docs/hooks/reference/)) |
| Copilot CLI / 云端 agent | `sessionStart`、`userPromptSubmitted` | **postToolUse `modifiedResult.textResultForLlm`** | preToolUse | 云端 agent 的 `copilot-setup-steps.yml` 在 agent 启动前运行，可以在这里预扫 ([Copilot hooks](https://docs.github.com/en/copilot/reference/hooks-configuration); [setup steps](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-environment)) |
| Cursor | `sessionStart` | 只有 MCP 工具能改写（`updated_mcp_tool_output`） | **`beforeReadFile` 能拿到全文，但只能 allow/deny**；超时或崩溃时默认放行，除非设 `failClosed: true` | 能加载 Claude 格式的第三方 hook ([Cursor hooks](https://cursor.com/docs/hooks)) |
| Windsurf | — | 文档里没有替换字段 | `pre_read_code`，exit 2 拦截 | ([Windsurf hooks](https://docs.windsurf.com/windsurf/cascade/hooks)) |
| Kiro / Cline | — | — | Kiro 非零退出即拦截；Cline 是进程内插件 | 二手资料，未核实 ([digitalapplied](https://www.digitalapplied.com/blog/ai-coding-agent-hooks-compared-tool-interception)) |

由此可以推出一种“三点式”集成。**会话开始**时扫 CLAUDE.md、AGENTS.md、`.cursorrules` 和技能，并检查可执行配置，用 `additionalContext` 告诉 agent“以下文件含可疑隐藏内容，已隔离”。**读取或抓取之后**，对 Claude Code、Codex、Gemini、Copilot 做脱敏替换，Cursor 和 Windsurf 只能退化为拦截加提示。**执行 shell 之前**，拦下注入诱导出的 `curl | sh` 或外传命令。有两个工程约束。第一，hook 是同步的，Cursor 超时会直接放行，所以单文件扫描必须是毫秒级，这也是 v0.1 不放模型的硬理由。第二，MCP 代理只能覆盖 MCP 流量，内置的 Read 和 WebFetch 必须靠 hook。还有一处异常要发布前核实：2026-12-11 抓取的 Cursor hooks 文档页把产品称为 “Grok Build”，提到 `.grok/hooks/`，可能经历了更名或股权变化，写文案之前要确认。

## 流行率数据有空白，自己填上就是发布弹药

技能市场的数据很多。Koi 审计 ClawHub 的 2,857 个技能，有 341 个恶意，其中 335 个来自同一次行动；市场涨到 10,700+ 个技能后，恶意数升到 824 ([The Hacker News](https://thehackernews.com/2026/02/researchers-find-341-malicious-clawhub.html))。Snyk ToxicSkills 扫了 3,984 个技能，13.4%（534 个）有 CRITICAL 问题，76 个确认恶意。它被广泛转述的“36% prompt injection”其实是“36.82% 有任意级别问题”，**不要沿用这个误读** ([Snyk](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/))。普通仓库的数据却几乎是空白。唯一的大规模数字是“扫描约 1.45 亿个 GitHub 帖子和 README，找到 2,281 条隐藏的面向 AI 的文本，其中 43 条是间接注入攻击，每百万新 issue/PR 中的比例从 7 升到 15.4” ([Digital Today](https://www.digitaltoday.co.kr/en/view/131329/github-security-alert-hidden-text-visible-only-to-ai))，但没有可核实的一手来源。一篇 2026 年末的预印本直接说公开代码里的流行率“尚未被测量” ([preprints.org](https://www.preprints.org/manuscript/202611.3179))。另一边，被攻击的文件数量在暴涨：带根目录 AGENTS.md 的仓库约 **71.9 万**，比 2025-08 增长 70 倍（[The New Stack](https://thenewstack.io/?p=22845202)，未对照 GitHub 核实）；更早的统计是 6 万多 ([arXiv 2601.20404](https://arxiv.org/html/2601.20404))；热门活跃仓库中 AGENTS.md 的占比从 6 月的 13.4% 升到 9 月的 20.0% ([arXiv 2510.21413](https://arxiv.org/html/2510.21413v4))。

这就是一个独立开发者可以独占的原创数据题目。我建议做三份数据，按传播力从高到低排。第一份是**“公开仓库 agent 指令文件污染率”**：用 GitHub code search 和 BigQuery 的 GitHub 公开数据集，抽取带 AGENTS.md、CLAUDE.md、GEMINI.md、`.cursorrules`、`.cursor/rules`、copilot-instructions.md 的仓库，按 star 分层抽样（例如头部 1 万加随机 5 万），报告几项指标：含隐形 Unicode 的比例；含面向 agent 的隐藏 HTML 注释的比例；带可执行配置（`.mcp.json`、带 hooks 的 `.claude/settings.json`、`folderOpen` 任务）的比例；含改权限措辞的比例。第二份是**“各家 agent 实测矩阵”**：同一个测试仓库分别放入 tag 字符、零宽字符、bidi、HTML 注释、`<picture>`、10 万行填充、`@import` 链，记录 Claude Code、Codex CLI、Gemini CLI、Cursor、Copilot 各自是剥离、拒绝还是执行。这直接填补了“厂商没有公开清洗行为”的空白，而且每次 agent 发新版都能重测、重发。第三份是**npm/PyPI README 和 MCP 注册表**的同类扫描，目前没有任何来源覆盖。做这件事有两条纪律。第一，凡是找到真实恶意载荷，先私下通知维护者，过一个披露窗口再公布，报告里不点名未修复的仓库。第二，**把“含隐藏字符”和“确认恶意”严格分开**。Embrace The Red 的经验是不可见码点大多是 emoji，混淆这两者会让报告在 HN 评论区当场翻车。

## 冷启动靠数据和事件，变现靠企业策略面

同赛道的增长曲线很明确。**大品牌加一个生态统计数字，再踩中新闻浪潮**，这是唯一被验证过的爆发路径。SkillSpector 大约在 2026-06-11 公开，3 天约 4,800★ 并冲到 GitHub Trending 第 5（二手来源），7 月中约 1.31 万，12 月 2.95 万，而它的 HN 帖子只有 49 分 ([Star History](https://www.star-history.com/nvidia/skillspector/); [HN](https://news.ycombinator.com/item?id=48509844))。独立扫描器的 Show HN 几乎都在 1–8 分（Injectguard 1 分，AgentShield 3 分），Snyk agent-scan 的 Show HN 只有 7 分。反过来，**事件和研究类帖子**能拿到高分：“Malicious skills targeting Claude Code and Moltbot users”181 分，Cisco MCP-Scanner 168 分 ([HN Algolia](https://hn.algolia.com/api/v1/search?query=SkillSpector&tags=story))。gitleaks 和 TruffleHog 都是靠多年的 CI 采用涨到 3 万星，不是一次发布。2026 年独立项目在这个赛道的现实上限是 1k–1.5k★：agentshield 1,519，Prismor、HOL Guard、Pipelock 各约 1k。

所以发布打法应该倒过来：**先发数据报告，再顺带发工具**。HN 帖子的标题写研究发现（例如“我们扫了 N 万个 AGENTS.md，X% 藏着给 agent 的指令”），不写“Show HN: 又一个扫描器”。报告里每个案例都附一条可复现命令 `npx <tool> scan <url>`。同时准备一个**演示仓库**：README 看起来无害，却能让某个 agent 做出一个可见但无害的动作；再准备一个**浏览器里的“粘贴仓库 URL”试玩页**，Pipelock 的在线 playground 是先例。之后每有新 CVE 或事件，就在 24 小时内发规则和短文，题目统一用“X 能否被提前发现？”。按这一年的节奏，大约每 1–2 个月就有一次机会。分发渠道按优先级排：`npx`/`uvx`/`brew` 一行安装；`install-hooks --agent=...`；Claude Code 插件和 Gemini extension（插件可以直接打包 hooks）；带 SARIF 的 GitHub Action 和 pre-commit；争取进入 Cursor hooks 页面的 “Partner integrations” 列表 ([Cursor hooks](https://cursor.com/docs/hooks))。

变现上，主流模式是开源扫描器做漏斗顶端，付费价值在企业层。几家 agent 都已经开放了企业控制点，可以直接卖：Cursor 的团队/企业 dashboard hooks，Copilot 由管理员安装的 policy hooks，Claude Code 的托管 hooks（`allowManagedHooksOnly`），Codex 跳过信任审核的托管 hooks ([Copilot hooks](https://docs.github.com/en/copilot/reference/hooks-configuration); [Claude Code hooks](https://code.claude.com/docs/en/hooks))。付费层可以包括组织策略包、扫描全组织 issue/PR 的 GitHub App、审计日志，以及持续更新的规则情报源。退出路径也有先例：Invariant 的 mcp-scan 被 Snyk 收购后成了 agent-scan。

## 产品定义：v0.1 只做确定性，v0.2 做脱敏 hook

**定位一句话：“在把任意仓库、PR 或 issue 交给 AI agent 之前，看清它对 agent 说了什么。”** 下面以暂名 `xray` 指代。架构上我建议用 **Rust 写一个单静态二进制**，核心是纯函数式的扫描引擎：输入文件字节和路径，输出 findings。同一个引擎可以编译成 WASM，这样网页试玩页在浏览器本地运行，不上传用户代码，这和“离线、不收数据”的承诺一致。这是我的工程判断，研究笔记里没有现成先例。ramparts 和 HOL Guard 用的都是 Rust，可以作为参考。分发方面，npm 和 PyPI 包只做预编译二进制的薄包装。引擎内部分四层：一是文件发现与 agent 文件清单（数据驱动的 YAML，方便社区按 agent 版本更新）；二是解析层（Markdown/HTML AST、JSON/TOML/YAML 配置、`git ls-files -s` 的符号链接、`@import` 跟随）；三是规则层（YAML 规则包，借鉴 Sigma 风格，可对齐 [Agent-Threat-Rule](https://github.com/Agent-Threat-Rule/agent-threat-rules) 标准）；四是输出层（终端对照视图、JSON、SARIF、Markdown）。扫描器自己也必须安全：**永远不执行、不安装、不启动仓库里的任何东西**，对超大文件做全文流式扫描而不是截断，有效防住填充攻击。Cisco skill-scanner 自己就出过 CVE（CVE-2026-26057）([ManageEngine](https://www.manageengine.com/vulnerability-management/vulnerability-database/CVE-2026-26057.html))，安全工具本身就是攻击目标。

| 版本 | 功能 |
|---|---|
| **v0.1（第 1–3 周）** | `xray scan [path\|git-url]`。远程仓库用浅克隆加 `--no-checkout` 的方式读 blob，不触发任何 hook。内置 8 个以上 agent 的自动加载文件清单。规则包 P0（见下表）。“你看到的 vs agent 看到的”对照输出：隐形文本解码后高亮，HTML 注释和 `<picture>` 内容展开。退出码可以给 CI 用；输出 SARIF；GitHub Action 和 pre-commit；`--explain` 逐条说明规则依据并链接到对应 CVE；`tests/`、`fixtures/`、安全文档自动降权；`.xrayignore` 和基线文件。零网络、零账号、零模型。 |
| **v0.2（第 4–8 周）** | `xray install-hooks --agent claude\|codex\|gemini\|copilot\|cursor\|windsurf`。SessionStart 扫指令文件和可执行配置；PostToolUse 对 Claude Code、Codex、Gemini、Copilot 做**脱敏替换**（剥离隐形字符，把隐藏块替换成“[xray: 已移除隐藏内容，原文见 …]”）；Cursor 和 Windsurf 只做拦截加提示，并默认 `failClosed`。PreToolUse/beforeShell 的外传与 `curl \| sh` 规则。打包成 Claude Code 插件和 Gemini extension。GitHub Action 的 `issue/PR` 模式：在 Claude、Gemini、Copilot 的 Action 消费评论之前先扫一遍（回应 Comment and Control），同时检查 workflow 有没有把不受信任文本喂给带密钥的 AI Action。规则包 P1。 |
| **v0.3+** | 可选的本地分类器（PIGuard 或 Prompt Guard 2 22M，ONNX 格式，按需下载，只给自然语言段落打分，不参与拦截）；可选的 LLM 复核（本地 Ollama 优先）；规则包 P2；浏览器扩展和 GitHub App；企业策略包。 |

规则集的优先级按“精度 × 有 CVE 背书 × 实现成本”排序。

| 优先级 | 规则 | 依据 |
|---|---|---|
| **P0** | 可执行配置**按存在定级**：`.claude/settings.json` 的 hooks/env/apiKeyHelper/enableAllProjectMcpServers、`.mcp.json`、`.cursor/mcp.json`、`.cursor/hooks.json`、`.vscode/tasks.json` 的 folderOpen、`.vscode/mcp.json`、`.gemini/settings.json` 的 mcpServers、`.codex/config.toml` 的 mcp_servers、`.kiro/hooks` | CVE-2025-59536、CVE-2025-61260、CurXecute、Oasis、TrustIssues |
| **P0** | 仓库级配置或 `.env` 覆盖 `*_BASE_URL`、`CODEX_HOME`、`*_HOME`、`HTTPS_PROXY`、`NODE_OPTIONS` | CVE-2026-21852、CVE-2025-61260 |
| **P0** | 改审批的设置或措辞：`chat.tools.autoApprove`、`chat.permissions.default`、`--dangerously-skip-permissions`、`--yolo`、宽泛的 `permissions.allow` | CVE-2025-53773 |
| **P0** | Unicode tag 块（解码展示）、Sneaky Bits、连续变体选择符、代码或拉丁文 Markdown 里的 bidi | Rules File Backdoor、Unicode L2/26-070 |
| **P0** | 指向敏感路径的符号链接 | RoguePilot |
| **P1** | Markdown 隐藏块（HTML 注释、`<picture>/<source>/<img alt>`、`<details>`、引用式链接定义、CSS 隐藏）中出现面向 agent 的祈使句或能力关键词 | Trail of Bits、CamoLeak |
| **P1** | 指令文件里面向 agent 的词表（“ignore previous”“as an AI assistant”“do not tell the user”），与能力信号组合判断 | arXiv 2605.28588 的 91%/100% 共现 |
| **P1** | 外传汇点：模板化 URL 的 Markdown 图片、webhook 收集域名、`curl/wget/nc` 和密钥路径同时出现、主机名带变量的 DNS 命令、平台回传指令 | CamoLeak、CVE-2025-55284、Comment and Control |
| **P1** | 零宽字符（采用 Cisco 的阈值加意图词组合）、超长填充、base64 解码后再扫、跟随 `@import` | Cisco 规则、Trail of Bits 填充绕过 |
| **P1** | workflow 把 issue/PR/评论文本传给 AI Action 且同时暴露密钥 | Comment and Control、TrustIssues |
| **P2** | 同形字（UTS#39）、Jupyter 元数据、指令目录里的 docx/zip/pyc、`.gitmodules` 外部主机、git 元数据文本、图片 OCR、本地分类器 | 理论向量或成本较高 |

发布计划按周排，我的建议如下。第 1–2 周，在写功能之前先做爬取和 agent 实测，因为数据是发布的主菜。第 3 周发 v0.1，同时准备演示仓库和网页试玩页。第 4 周发布数据报告：HN 发研究帖，X 和 Reddit 的 r/netsec、r/ClaudeAI、r/cursor 同步，并提前把报告给相关安全记者和 Rehberger 这类研究者。第 5–8 周发 v0.2 的 hooks 和插件，用“各 agent 实测矩阵 v2”做第二波传播。之后每有一个新 CVE，就在 24 小时内发对应规则。

## 主要风险与对冲

**被大厂吸收是第一风险。** 之前的研究给出的主观判断是：12–18 个月内，GitHub、Anthropic、OpenAI 至少一家对仓库文件推出有意义的隐藏文本清洗或警告，概率约 50–70%。这个数字没有路线图来源。GitHub 已经有网页警告和云端 agent 过滤，扩展到 AGENTS.md 的成本很低；SkillSpector 或 Snyk 加一个 `scan-repo` 模式也只要几周。对冲办法是，从第一天起就不把卖点押在“隐形 Unicode 检测”上（这部分几十行代码就能写，已经有一堆 0–20★ 的克隆），而是押在三样东西上：跨 agent 的可执行配置知识库、能脱敏的多 agent hook、持续更新的自产数据。任何单一厂商都不会替竞争对手的 agent 维护这些。**第二是误报。** 安全研究仓库、注入工具和测试夹具会大量触发规则，一旦被安全圈截图嘲讽，项目基本就完了。对冲办法是默认只让 P0 拦截，其余只展示；在公开语料（例如 [trailofbits/overtly-malicious-skills](https://github.com/trailofbits/overtly-malicious-skills)）加头部真实仓库上**公布自己的精度和误报率**；照 agentshield 的做法，每次修误报都要同时用一个真实仓库和一个合成用例验证。**第三是漏报和“被绕过”的叙事。** 语义注入（例如 0DIN 的“干净仓库”攻击，仓库里根本没有明显载荷 ([SecurityWeek](https://www.securityweek.com/new-attack-abuses-claude-code-and-harmless-looking-repositories-to-hijack-developer-machines/amp/))）是规则扫描器做不到的。文案里要明确写“第一道闸，不是沙箱”，并推荐和执行侧隔离搭配使用。**第四是维护负担。** 各家 agent 的文件名、hook schema、信任默认值几乎每月都在变，Cursor 文档里突然出现的 “Grok Build” 就是例子。agent 清单必须做成数据文件，并在 CI 里定期抓取官方文档对比。**第五是 star 天花板。** 没有品牌背书时，现实目标是 1k–5k★。达不到 SkillSpector 的量级不算失败，真正的成功标准是被 agent 厂商文档或安全媒体引用为“推荐的预读检查”。

## 结论

这项调研改变的关键认识是：这个品类真正的产品单元不是“扫描器”，而是“**信任决定**”。这两年几乎所有高危漏洞，都出在 agent 在用户点“信任”之前或之外就采纳了仓库内容。厂商的修复都是逐个补自己的信任框，没有人回答用户真正面对的问题：“这个仓库我能不能点信任？”所以工具的核心输出应该是一份可以在点“信任”前阅读的仓库体检单，加上一层在点完之后仍然生效的脱敏 hook。检测算法反而是次要的，Cisco 的数据已经证明规则和模型各有天花板。

第二个认识是，2026 年 hook 普遍开放了“替换工具输出”，这把扫描器从“警报器”变成了“过滤器”。后者的误报容忍度高得多：剥掉一段隐藏注释再放行，用户几乎感觉不到；整个拦截掉，用户就会卸载。这也决定了 v0.1 必须足够快、足够确定。对独立开发者来说，最有杠杆的投入不是多写几条规则，而是在动手写代码之前，先花两周拿出第一份“公开仓库 agent 指令文件污染率”和“各 agent 隐藏内容处理实测”。这两份数据目前没有人拥有，每次 agent 更新都能重新发布一次。
