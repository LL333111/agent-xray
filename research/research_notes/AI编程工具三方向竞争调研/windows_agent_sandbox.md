# Native Windows sandboxing for AI coding agents: landscape as of 2026-12-11

Method: GitHub source read with `gh api` / `gh repo view` (star counts as of 2026-12-11), primary docs from vendors (Codex docs, Claude Code docs, Gemini CLI repo docs, GitHub changelog, Windows Experience blog), and web search for secondary coverage. Secondary sources are labeled as such.

## Q1. OpenAI Codex: what windows-sandbox-rs, windows-sandbox-service and mxc-sandbox do, status, reusability

### Takeaway
Codex has three Windows sandbox backends. **MXC** (Microsoft's OS-native process container) is now recommended and is the default in the Codex desktop app for consumer accounts on supported devices; Microsoft says "OpenAI has turned MXC on by default in Codex". The two legacy backends are **elevated** (dedicated sandbox users + ACLs + firewall/WFP, needs admin setup) and **unelevated** (restricted token + ACLs, weaker network isolation). The code is Apache-2.0 Rust inside a 138k-star monorepo and is tightly bound to Codex's permission profile. It is not packaged as a standalone "sandbox any agent" tool. Because MXC itself is a public Microsoft SDK, a third party doesn't need Codex's code anyway.

### Cited Findings
- openai/codex: 137,961 stars, last pushed 2026-12-11. Under `codex-rs/` it contains `windows-sandbox-rs`, `windows-sandbox-service` and `mxc-sandbox` — [gh repo view / gh api contents](https://github.com/openai/codex/tree/main/codex-rs)
- **windows-sandbox-rs** source files show the legacy design:
  - `token.rs` / `token_user.rs` / `token_groups_tests.rs`: restricted tokens.
  - `identity.rs`, `hide_users.rs`, `setup_provisioning.rs`, `dpapi.rs`: sandbox user accounts, with credentials stored through DPAPI.
  - `acl.rs`, `workspace_acl.rs`, `deny_read_acl.rs`, `deny_read_resolver.rs`: ACL-based write and deny-read boundaries.
  - `wfp.rs` / `wfp_setup.rs`: Windows Filtering Platform network blocking.
  - `desktop.rs`: a private desktop for UI isolation.
  - `app_package.rs` / `package_identity.rs`: AppContainer/package identity.
  - `conpty`: pseudo-console support.
  - `elevated`, `codex-windows-sandbox-setup.manifest`: the elevated setup helper.
  - `sandbox_smoketests.py`: smoke tests.
  — [openai/codex codex-rs/windows-sandbox-rs/src](https://github.com/openai/codex/tree/main/codex-rs/windows-sandbox-rs/src)
- **windows-sandbox-service** is a Windows service: `service.rs`, `ipc.rs`, `provisioning.rs`, `machine_policy.rs`, `package_lifecycle.rs`, `uninstall_policy.rs`. Its oldest visible commit is "Add Windows sandbox service lifecycle scaffolding (#42341)" on 2026-09-02, which suggests it moves provisioning into a privileged service. — [openai/codex windows-sandbox-service](https://github.com/openai/codex/tree/main/codex-rs/windows-sandbox-service)
- **mxc-sandbox** was first committed 2026-09-04: "Add a native Windows MXC sandbox adapter (#42841)". Per its README:
  - It routes the command "directly into Microsoft's public MXC V1 SDK". It "never invokes MXC's AppContainer dispatcher, edits host ACLs, creates sandbox users, runs setup, or requests elevation".
  - The child process is created suspended, assigned to a kill-on-close Job Object, then resumed.
  - Network: loopback is allowed (including the Codex proxy listeners). Direct non-loopback egress and general inbound traffic are denied, and direct DNS is denied.
  - Clipboard, input-injection and desktop/system-control are restricted, while Win32k stays available so PowerShell can start.
  - Deny-path enforcement depends on a host capability probe.
  - Selection: `windows.sandbox = "mxc"` (strict) or the default-off `features.prefer_mxc`. "Desktop can supply `-c features.prefer_mxc=true` from its saved rollout decision."
  - `codex sandbox windows` is the debug entry point.
  — [mxc-sandbox README](https://github.com/openai/codex/blob/main/codex-rs/mxc-sandbox/README.md)
- The Codex docs table of modes:
  - **MXC**: "The recommended sandbox on compatible Windows devices". It needs no admin setup, extra accounts or firewall rules.
  - **elevated**: "preferred legacy fallback". It uses "dedicated lower-privilege sandbox users, filesystem permission boundaries, firewall rules, and local policy changes" and requires admin-approved setup.
  - **unelevated**: "a restricted Windows token derived from your current user" plus ACLs. It has "weaker network isolation and no denied read paths".
  - The desktop app "automatically prefers MXC for consumer accounts". CLI users opt in with `prefer_mxc = true`.
  - MXC needs Win11 24H2 build 26100.9278 or 25H2 build 26200.9278. Child processes die when the foreground command exits, so detached dev servers don't survive.
  - Windows 10 is best effort.
  — [Codex docs: Windows sandbox](https://learn.chatgpt.com/docs/windows/windows-sandbox) (redirected from developers.openai.com/codex/windows)
- "OpenAI has turned MXC on by default in Codex" — [Windows Experience Blog, Ignite 2026, 2026-11-17](https://blogs.windows.com/windowsexperience/2026/11/17/microsoft-ignite-2026-building-windows-for-the-next-era-of-work/)
- Pain signal: there are many small user repos fixing Codex Windows sandbox breakage. Examples:
  - zjfnkvz/codex-windows-sandbox-fix (2026-10-08): "setup refresh had errors".
  - Xin-max666/codex-windows-sandbox-credential-recovery (2026-08-04): a CryptUnprotect error.
  - 1113878425-alt/codex-windows-sandbox-fix: "能读不能写" (can read but not write).
  - Lumikaflare/codex-windows-sandbox-proxy-fix.
  — [gh search repos "codex windows sandbox"](https://github.com/search?q=codex+windows+sandbox&type=repositories)

### Inferences
- The legacy elevated design (sandbox user + ACL + WFP) has real operational cost: admin setup, DPAPI credential failures, and logon-right "Error 1385" on enterprise machines. That cost is why OpenAI moved to MXC.
- Codex's crates could be vendored but carry no standalone CLI or generic API promise. Practically, nobody needs to: MXC is the reusable layer.

### Gaps
- No exact date was found for when MXC became Codex desktop's default. The Windows blog (2026-11-17) says "on by default"; the Codex docs say "prefers MXC for consumer accounts" while CLI stays opt-in.
- The windows-sandbox-rs first-commit date is unknown (commit listing was capped at 100). Older notes (unverified here) put the Codex Windows sandbox in experimental status around late 2025.

## Q2. Anthropic Claude Code / sandbox-runtime on native Windows

### Takeaway
As of Dec 2026, Claude Code's built-in sandbox still does **not** run on native Windows; on Windows it officially requires WSL2. Anthropic's standalone `sandbox-runtime` (srt, 7.5k stars) does have a **Windows alpha**. It uses a dedicated `srt-sandbox` local user, a write-restricted token, explicit ACEs on the working tree, and a machine-wide WFP egress fence routed through its proxies. Anthropic is also named as an MXC adopter.

### Cited Findings
- Claude Code docs: "The sandbox runs on macOS, Linux, and WSL2. On native Windows, Claude Code runs commands unsandboxed." With `failIfUnavailable`, Claude Code exits at startup on native Windows. The docs mention no planned Windows support. — [Claude Code docs: Sandboxing](https://code.claude.com/docs/en/sandboxing)
- anthropic-experimental/sandbox-runtime: 7,488 stars, created 2025-10-20, pushed 2026-12-02, latest release v0.0.83 on 2026-11-13.
  - README: "Windows: Alpha — uses a bundled `srt-win.exe` helper". It "Runs the sandboxed process under a dedicated `srt-sandbox` local user account, with a Windows Filtering Platform egress fence keyed on that account's SID, a write-restricted token, and explicit ACEs on the working tree".
  - Known limit: the WFP filters "do not follow a sandboxed process that puts a different token on a thread before creating a socket, nor traffic that a system service carries on its behalf".
  - The ACL grant is session-wide.
  - Windows-related release notes go back to at least v0.0.57 (2026-06-23).
  — [sandbox-runtime README](https://github.com/anthropic-experimental/sandbox-runtime)
- Anthropic is listed among the 20+ builders "building on MXC", with no details given — [Windows Experience Blog 2026-11-17](https://blogs.windows.com/windowsexperience/2026/11/17/microsoft-ignite-2026-building-windows-for-the-next-era-of-work/)
- Secondary: srt v0.0.76 documents the native Windows alpha, but Claude Code's docs still require WSL2 — [rywalker.com](https://rywalker.com/research/anthropic-sandbox-runtime) (third-party)

### Inferences
- Anthropic has the pieces (srt alpha, MXC partnership). Wiring them into Claude Code on Windows is plausible within months, which would remove the single biggest "Claude Code on Windows is unsandboxed" pain point.
- srt is already a generic "sandbox any command" CLI (`srt <cmd>`). Once its Windows support leaves alpha it directly overlaps a "sandbox any agent with one command" tool.

### Gaps
- No Anthropic roadmap or date for native-Windows sandboxing in Claude Code was found.

## Q3. Gemini CLI, GitHub Copilot CLI, Cursor

### Takeaway
- **Copilot CLI** has GA native Windows sandboxing built on MXC (2026-10-07), off by default.
- **Gemini CLI** has a native "windows-native" sandbox (PR merged 2026-03-19) built on restricted tokens and low integrity.
- **Cursor** officially rolled out Windows sandboxing via WSL2 (Feb 2026); secondary reports say native-Windows terminals are still unsandboxed.

### Cited Findings
- **Copilot**: "Local sandboxing for GitHub Copilot now generally available" (changelog dated 2026-10-07). It covers Copilot CLI, the Copilot app, and VS Code Agent Host sessions, at no extra cost. It is powered by MXC, which translates a common policy into native OS controls across Windows, macOS and Linux. Enterprise-managed settings can require sandboxing. — [GitHub Changelog 2026-10-07](https://github.blog/changelog/2026-10-07-local-sandboxing-for-github-copilot-now-generally-available/); public preview was [2026-06-02/06-23](https://github.blog/changelog/2026-06-02-cloud-and-local-sandboxes-for-github-copilot-now-in-public-preview)
- Copilot sandbox details (secondary):
  - Enabled with `/sandbox enable`.
  - Uses the MXC ProcessContainer "BaseContainer" tier.
  - Requires Win11 25H2 + KB5124010 or 26H1 + KB5124006.
  - Built-in file tools run in the CLI process and are not covered by the OS sandbox.
  — [windowsforum](https://windowsforum.com/news/github-copilot-local-sandboxing-reaches-ga-windows-11-requirements-defaults-and-security-limits.447543/), [startdebugging.net](https://startdebugging.net/2026/10/how-to-turn-on-copilot-local-sandboxing-and-restrict-what-an-agent-can-touch/) (third-party). The GitHub Docs page may still say "public preview / Windows Insiders" (stale) — [docs.github.com](https://docs.github.com/en/copilot/concepts/about-cloud-and-local-sandboxes)
- **Gemini CLI** (109,908 stars): PR #21807 "feat(core): implement native Windows sandboxing" was MERGED 2026-03-19 (restricted tokens + MIC, with a C# helper per the PR description).
  - The repo docs ("3. Windows Native Sandbox (Windows only)") say it "uses the `icacls` command to set a 'Low Mandatory Level' on files and directories it needs to write to". These changes "are persistent on the filesystem", and system folders are skipped.
  - Config value: `"windows-native"`.
  — [PR #21807](https://github.com/google-gemini/gemini-cli/pull/21807); [gemini-cli docs/cli/sandbox.md](https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/sandbox.md)
  - An AppContainer backend was proposed in [issue #20780](https://github.com/google-gemini/gemini-cli/issues/20780). Its status wasn't verified.
- **Cursor**: "Over the last three months, we've rolled out agent sandboxing on macOS, Linux, and Windows" (Feb 2026). The blog says the Windows implementation runs the Linux sandbox inside WSL2. Cursor called a native Windows sandbox much harder and said it was working with Microsoft on primitives. — [Cursor blog](https://cursor.com/blog/agent-sandboxing), [Cursor on X](https://x.com/cursor_ai/status/2024544628687687879). A forum report says sandboxing is unsupported on native Windows in cursor-sdk — [Cursor forum](https://forum.cursor.com/t/cursor-sdk-v0-1-6-windows-os-get-blocking-os-set-blocking-not-available-sandboxing-unsuspported/162520)
- github/copilot-cli repo: 11,561 stars — gh repo view

### Inferences
- The two vendors closest to Microsoft (GitHub, OpenAI) are already on MXC. Google uses its own low-IL approach, which leaves persistent Low IL labels on files, a known usability wart. Cursor is presumably waiting on MXC (unconfirmed). A Cursor move to MXC would be the natural next step.

### Gaps
- No primary 2026-H2 Cursor doc was found confirming native-Windows status. Whether Gemini CLI plans to adopt MXC is unknown.

## Q4. Microsoft: MXC, Agent Workspace, Windows Sandbox

### Takeaway
Microsoft eXecution Container (MXC) is Microsoft's agent-containment tech. It is open source (MIT, microsoft/mxc, 3,255 stars, created 2026-02-06, v1.0.0 on 2026-10-07, v1.2.0 on 2026-12-05) and GA on Windows 11 since October 2026. It is cross-platform: ProcessContainer on Windows, bubblewrap on Linux, Seatbelt on macOS. It ships Rust, .NET and Node SDKs and a `wxc-exec.exe` JSON-driven executor. This is essentially the "generic agent sandbox" layer, built into the OS by the platform owner.

### Cited Findings
- microsoft/mxc README: "MXC is a sandboxed code execution system for running untrusted code (model output, plugins, and tools) on Windows, Linux, and macOS".
  - Backends: ProcessContainer (Windows default), Windows Sandbox\*, WSLC, MicroVM\* (NVX, x64), Hyperlight\*, IsolationSession, LXC, Bubblewrap and Seatbelt. \* marks experimental.
  - Policies: filesystem (RO/RW/deny), network (proxy, outbound controls, host filtering) and UI (clipboard/display).
  - SDKs: crates.io `mxc-sdk`, NuGet `Microsoft.Mxc.Sdk`, npm `@microsoft/mxc-sdk`.
  - "Non-SDK consumption: Platform-specific executor binaries, such as `wxc-exec.exe`, accept JSON container-creation requests". It also offers `--debug` and `--audit` (diagnose access-denied failures).
  - Releases: v0.9.0 (2026-09-29), v1.0.0 (2026-10-07), v1.1.0 (2026-11-15), v1.2.0 (2026-12-05).
  — [microsoft/mxc](https://github.com/microsoft/mxc)
- ProcessContainer OS support: process isolation on 24H2/25H2 needs build x.9278 (KB5120998, Aug 2026); session isolation needs x.9550 (KB5124010, Sep 2026); 26H2 needs 26300.9550; 26H1 needs 28000.2804. Learning Mode (denial capture) is probed at runtime. — [mxc os-version-support.md](https://github.com/microsoft/mxc/blob/main/docs/backends/process-container/os-version-support.md)
- Ignite 2026 (2026-11-17):
  - "Microsoft Execution Containers (MXC) has been generally available on Windows 11 since October." "MXC works on Windows, Linux and macOS, and on Windows it's built into the operating system."
  - Process container improvements are in preview, learning and permissive modes are GA, and Local Micro VMs are experimental.
  - Intune can set MXC policies, and Agent 365 governance extends to local agents.
  - Adopters: OpenAI (default in Codex), Meta (tens of thousands of devices), and Anthropic, Box, Perplexity and Replit among more than 20 builders.
  — [Windows Experience Blog](https://blogs.windows.com/windowsexperience/2026/11/17/microsoft-ignite-2026-building-windows-for-the-next-era-of-work/)
- Agent Workspace: the Ignite 2026 blog does not mention it. Secondary coverage says it remains in private preview. It was introduced around Ignite 2025 (Nov 2025) as a contained desktop session with separate agent accounts, and was originally an Insider-only experimental toggle. — [windowsforum (Ignite 2026 preview limits)](https://windowsforum.com/news/windows-11-ai-agent-security-at-ignite-2026-mxc-intune-controls-and-preview-limits.452789/), [windowsforum 2025](https://windowsforum.com/news/windows-11-becomes-an-agentic-os-to-host-autonomous-ai-agents.390674/) (secondary; older)
- Ecosystem already building on MXC: langchain-ai/langchain-mxc (created 2026-12-08), small demos such as jasoncausey/boxed-mxc-sandbox and Pramodnm/MXC-Sandbox, and a hands-on blog from 2026-06-16 — [gh search "mxc sandbox"](https://github.com/search?q=mxc+sandbox&type=repositories); [dipjyoti.dev](https://dipjyoti.dev/blog/2026-06-16-mxc-agent-containment/)

### Inferences
- The environment this research ran in is Windows 11 Home build 26300. If Home build 26300.9550+ qualifies, MXC ProcessContainer is available on Home: the OS-support table lists builds, not editions. This is unlike Windows Sandbox (wsb), which has historically been Pro/Enterprise/Education only (training knowledge, not re-verified for 2026).
- MXC already provides a JSON-policy CLI (`wxc-exec.exe`) plus npm/NuGet/crates SDKs. So the low-level "sandbox a process on Windows" problem is solved by the platform vendor. What remains open is the UX and agent-specific policy layer.

### Gaps
- Not verified: whether MXC ProcessContainer works on Windows 11 **Home** (no edition statement found); exact Windows Sandbox/wsb CLI edition status in 2026; Agent Workspace GA date (none found).

## Q5. Open-source landscape: generic and third-party Windows agent sandboxes

### Takeaway
No breakout OSS "sandbox any agent on Windows" tool exists. The dedicated projects are all tiny: fmuecke/agent-win-sandbox has 10 stars, WABOX 4, and michaelkonecny/windows-agent-sandbox 0. The big "agent sandbox" projects are cloud/VM/container based (cua, e2b, daytona, container-use) or Linux/macOS-first, not native Windows process sandboxes. The space was left empty mainly because vendors and Microsoft moved first.

### Cited Findings
Star counts as of 2026-12-11, from `gh repo view` / `gh search repos`:

| Repo | Stars | Notes |
|---|---|---|
| fmuecke/agent-win-sandbox | 10 | Created 2026-08-05, pushed 2026-12-07. "Isolation for AI agents like Claude Code or GitHub Copilot on native Windows to use native buildchain, no docker/WSL". Notes that tools like Claude Code don't get MXC sandboxing automatically ([repo](https://github.com/fmuecke/agent-win-sandbox)) |
| Vinayak-RZ/WABOX | 4 | Created 2026-06-24 |
| michaelkonecny/windows-agent-sandbox | 0 | Created 2026-09-10 |
| yzxz1996/gofastsh | 1 | Created 2026-12-10. Pure-Go Windows shell with AppContainer sandbox |
| HLenu/hybrid-computer-use | 0 | Child Session desktop + AppContainer |
| octocorvus/run_app_container | 13 | 2022, older |
| sandboxie-plus/Sandboxie | 20,270 | General-purpose Windows app sandbox, active (pushed 2026-12-11); not agent-specific |
| trycua/cua | 35,485 | Computer-use agents in VMs/containers |
| daytonaio/daytona | 71,148 | Cloud/dev sandboxes |
| e2b-dev/E2B | 15,208 | Cloud sandboxes |
| dagger/container-use | 4,116 | Container-based, needs Docker/Dagger |
| anthropic-experimental/sandbox-runtime | 7,488 | Windows alpha |
| microsoft/mxc | 3,255 | Official |

### Inferences
- The fact that srt (7.5k) and mxc (3.3k) have only low thousands of stars shows that even the official generic sandbox layers don't go viral. Sandboxing is infrastructure people adopt through their agent, not a standalone tool they star.
- Sandboxie-Plus (20k) shows Windows users want a "run this in a box" tool. But its model (file/registry virtualization) doesn't match "write only to the project dir, deny ~/.ssh, restrict egress".

### Gaps
- GitHub search is noisy; some relevant repos with unusual names may have been missed. Hacker News sentiment was not checked within the tool budget.

## Q6. Technical difficulty, remaining gaps, viral angle, and vendor risk

### Takeaway
Building it yourself on legacy primitives (AppContainer, restricted tokens, low IL, sandbox users + WFP) is hard and brittle, as Codex's long tail of breakage repos and Gemini's persistent-Low-IL caveat show. MXC now abstracts this away. The remaining gaps are UX, cross-agent policy and coverage of older or unsupported Windows builds, not core isolation. **Risk that vendors make a standalone tool unnecessary: HIGH.**

### Cited Findings
- Known pitfalls with evidence:
  - **Low IL persistence**: Gemini's low integrity labels persist on files after the session ends and need `icacls /setintegritylevel Medium` to reset — [gemini-cli sandbox docs](https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/sandbox.md)
  - **Sandbox-user approach** needs admin setup and the right logon type ("Error 1385"), and is blocked on some enterprise devices. It also triggers warnings when folders are writable by `Everyone` — [Codex docs](https://learn.chatgpt.com/docs/windows/windows-sandbox)
  - **DPAPI credential failures** (CryptUnprotect) and "setup refresh" failures — [community fix repos](https://github.com/search?q=codex+windows+sandbox&type=repositories)
  - **Deny-read globs** are a snapshot at process start, so files created later stay readable — Codex docs
  - **Hard links**: an allowed hard-link name can modify a file whose other name is denied — [mxc-sandbox README](https://github.com/openai/codex/blob/main/codex-rs/mxc-sandbox/README.md)
  - **Junctions and network shares** complicate ACL expansion, and slow shares can block startup for more than 5 seconds — mxc-sandbox README
  - **Dev servers**: a kill-on-close job kills detached dev servers when the foreground exits — Codex docs
  - **WFP gaps**: WFP filters don't follow thread impersonation or service-proxied traffic — [srt README](https://github.com/anthropic-experimental/sandbox-runtime)
  - **PowerShell** needs Win32k and desktop access — mxc-sandbox README
  - Cursor: native Windows sandboxing is "much harder" because primitives target browsers — [Cursor blog](https://cursor.com/blog/agent-sandboxing)
- AppContainer-specific issues with node, npm, git, python and cargo (named-pipe and registry access, `%APPDATA%` and `%LOCALAPPDATA%` caches, credential manager, loopback restrictions) are widely known. They were not freshly sourced here, so treat them as background knowledge. MXC reserves and virtualizes `LOCALAPPDATA` for this reason — mxc-sandbox README.

### Inferences
**Remaining gaps a third party could fill:**
1. **Claude Code on native Windows** is officially unsandboxed today. A wrapper that runs `claude`, its Bash children and its MCP servers under MXC ProcessContainer would fill a real gap, but only until Anthropic ships its own (srt Windows alpha plus MXC partner status point that way).
2. **Copilot covers shell commands only.** Its built-in file tools aren't sandboxed because they run in-process. A wrapper that contains the *entire agent process*, not just child shells, is a differentiator, though it conflicts with agents needing auth tokens in `~/.config`.
3. **One cross-agent policy file** (e.g. `.agentsandbox.json`) applied to any CLI agent (Claude, Gemini, Aider, opencode, Qwen-code), with presets for secrets (`~/.ssh`, `.env`, `~/.aws`) and package-registry egress allowlists.
4. **Older Windows** (Win10, pre-Aug-2026 Win11 builds) and orgs that haven't patched get no MXC. A fallback using restricted token + ACL + WFP is exactly the brittle path vendors are abandoning.
5. **Observability UX**: a learning mode that suggests a policy, plus a denial viewer. MXC already has `--audit`/Learning Mode at the SDK level, but there is no friendly TUI.

**Viral angle:** "Claude Code on Windows runs with zero sandbox. Fix it with one command (`boxit claude`)", with a demo GIF of a prompt-injected agent failing to read `~/.ssh/id_rsa`. Timing-dependent: it works only before Anthropic ships native support.

**Risk that vendors make it unnecessary: HIGH.**
- Microsoft owns the primitive (MXC, GA, MIT-licensed, Rust/.NET/Node SDKs plus `wxc-exec.exe`, Intune policies).
- OpenAI has it on by default and GitHub has it GA. Anthropic is a named MXC builder with its own srt Windows alpha. Google has its own native sandbox.
- A third-party tool would be a thin UX layer over MXC, easily cloned and likely superseded within 6–12 months.
- Breakout potential (thousands of stars) is plausible only as a fast, well-marketed Claude-Code-specific or multi-agent wrapper launched immediately. Even then, expected lifetime relevance is short.
- Historical comparison: srt reached about 7.5k stars and mxc about 3.3k despite official backing, which caps the realistic upside for an indie entrant.

### Gaps
- No public Anthropic date for Claude Code native-Windows sandboxing; no confirmation of MXC on Windows Home; no HN discussion data gathered.
