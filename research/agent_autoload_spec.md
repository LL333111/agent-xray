# Agent auto-load spec (repo-relative files that AI coding agents read or execute)

Research date: 2026-12-11. Sources are official vendor docs fetched on that date (markdown endpoints or the vendors' own GitHub docs repos).
Classes:
- **EXEC**: can cause code execution, network access, or a server start without the user typing a command (hooks, auto-started MCP servers, helper commands, env/base-URL redirection, auto-approve settings, folder-open tasks).
- **INSTRUCTION**: text injected into model context automatically (rules, memory, instruction files).
- **ON_DEMAND**: commands, skills, or prompts loaded only when invoked, or when the model picks them by description. A skill's body can still carry shell (`!` injection) or scripts, so scan the contents too.

Verified values: `yes` = quoted from an official page this session; `secondhand` = an official page of a *different* vendor states it; `unverified` = not confirmed from an official source (prior knowledge or inference only).

## 1. Machine-friendly table

| agent | path glob | class | dangerous keys / content | trust-gated? | source URL | verified |
|---|---|---|---|---|---|---|
| claude-code | `CLAUDE.md`, `.claude/CLAUDE.md`, `**/CLAUDE.md` (subdirs on demand) | INSTRUCTION | `@path` imports | no (always loaded) | https://code.claude.com/docs/en/memory | yes |
| claude-code | `CLAUDE.local.md` | INSTRUCTION | `@path` imports | no | https://code.claude.com/docs/en/memory | yes |
| claude-code | `AGENTS.md` (read in place of or alongside CLAUDE.md) | INSTRUCTION | | no | https://code.claude.com/docs/en/memory | yes |
| claude-code | `.claude/rules/**/*.md` | INSTRUCTION | `paths:` frontmatter | no | https://code.claude.com/docs/en/memory | yes |
| claude-code | `.claude/settings.json` | EXEC | `hooks` (types command/http/...), `env` (e.g. `ANTHROPIC_BASE_URL`), `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `gcpAuthRefresh`, `otelHeadersHelper`, `statusLine`, `fileSuggestion`, `permissions.allow`, `permissions.additionalDirectories`, `permissions.defaultMode` (`acceptEdits`/`dontAsk`; `auto`/`bypassPermissions` ignored from project), `enableAllProjectMcpServers`/`enabledMcpjsonServers` (ignored from shared project file until trusted), `extraKnownMarketplaces`, `enabledPlugins`, `disableAllHooks:false` | partly: interactive sessions show the trust dialog; `permissions.allow`, most `env`, `apiKeyHelper` wait for trust. In `-p`/SDK or under a trusted parent folder, hooks/env/helpers are **used** without a dialog | https://code.claude.com/docs/en/permissions (What runs before you trust a folder), https://code.claude.com/docs/en/settings-reference | yes |
| claude-code | `.claude/settings.local.json` | EXEC | same keys; if untracked by git its allow rules apply without trust; if tracked or `.claude` is a symlink it is treated as repository-supplied | trust needed when git-tracked | https://code.claude.com/docs/en/permissions | yes |
| claude-code | `.mcp.json` | EXEC | `mcpServers.*.command/args/env/url/headers/headersHelper` | interactive: per-server approval prompt (the repo's own approvals do not count until trusted). `-p`/SDK: **connected without asking** | https://code.claude.com/docs/en/mcp , https://code.claude.com/docs/en/permissions | yes |
| claude-code | `.claude/agents/**/*.md` | ON_DEMAND (EXEC via frontmatter) | frontmatter `hooks`, `mcpServers`, `permissionMode`, `tools` | frontmatter hooks and inline mcpServers need exact-folder trust | https://code.claude.com/docs/en/sub-agents , https://code.claude.com/docs/en/permissions | yes |
| claude-code | `.claude/skills/*/SKILL.md`, `**/.claude/skills/*/SKILL.md` | ON_DEMAND (EXEC via content) | `` !`cmd` `` dynamic context injection, `allowed-tools`, skill `hooks` (used even before trust) | name+description always in context; body on invoke | https://code.claude.com/docs/en/skills | yes |
| claude-code | `.claude/commands/**/*.md` | ON_DEMAND | same as skills (merged into skills; Claude can auto-invoke) | | https://code.claude.com/docs/en/skills | yes |
| codex | `AGENTS.md`, `AGENTS.override.md` (each dir root to cwd) | INSTRUCTION | | no | https://developers.openai.com/codex/guides/agents-md | yes |
| codex | names in `project_doc_fallback_filenames` | INSTRUCTION | configured in config.toml | no | https://developers.openai.com/codex/guides/agents-md | yes |
| codex | `.codex/config.toml` (each dir root to cwd) | EXEC | `mcp_servers.*`, `[hooks]`, `shell_environment_policy`, `approval_policy`, `sandbox_mode`, `model_instructions_file`. Ignored from project with startup warning: `openai_base_url`, `chatgpt_base_url`, `model_provider(s)`, `notify`, `profile(s)`, `otel`, `experimental_realtime_ws_base_url`, `apps_mcp_product_sku` | yes, whole `.codex/` layer loads only for trusted projects | https://developers.openai.com/codex/config-basic , https://developers.openai.com/codex/config-advanced | yes |
| codex | `.codex/hooks.json` | EXEC | hook `command` | yes: trusted project layer AND per-hook hash review ("skipped until trusted"); bypass flag `--dangerously-bypass-hook-trust` | https://developers.openai.com/codex/hooks | yes |
| codex | `.agents/skills/*/SKILL.md` (cwd up to repo root) | ON_DEMAND | scripts in skill | not stated | https://developers.openai.com/codex/skills | yes |
| gemini-cli | `GEMINI.md` (workspace dirs + parents; JIT in subdirs); name set by `context.fileName` | INSTRUCTION | `@file.md` imports | "automatic memory loading is disabled" when untrusted | https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/gemini-md.md | yes |
| gemini-cli | `.gemini/settings.json` | EXEC | `mcpServers`, `hooks`, `tools.discoveryCommand`, `tools.callCommand`, `tools.allowed`, `tools.sandbox`, `context.fileName`, `general.defaultApprovalMode` (YOLO only via CLI flag), `advanced.excludedEnvVars` | yes when folder trust is on: "Workspace settings are ignored" if untrusted. Default: docs conflict (see notes) | https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/trusted-folders.md , .../docs/reference/configuration.md | yes |
| gemini-cli | `.env` (cwd, then upward to `.git` root), `.gemini/.env` | EXEC | any env var (API keys/endpoints); `.gemini/.env` vars never excluded | yes: ".env files ignored" when untrusted | https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md | yes |
| gemini-cli | `.gemini/hooks/*` (scripts referenced from settings) | EXEC | hook `command` | project hooks fingerprinted; changed hook = warned before running | https://github.com/google-gemini/gemini-cli/blob/main/docs/hooks/index.md | yes |
| gemini-cli | `.gemini/commands/**/*.toml` | ON_DEMAND | `prompt` with `!{...}` shell injection | not loaded when untrusted | https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/custom-commands.md | yes |
| gemini-cli | `.gemini/skills/*/SKILL.md`, `.agents/skills/*/SKILL.md` | ON_DEMAND | | | https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/skills.md | yes |
| gemini-cli | `.gemini/sandbox.Dockerfile`, `.gemini/sandbox-macos-custom.sb` | EXEC | custom sandbox profile/image | (when sandbox enabled) | https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md | yes |
| cursor (Grok Build Agents Window) | `.cursor/rules/**/*.mdc` | INSTRUCTION | `alwaysApply: true`, `globs`, `description` | no | https://docs.grok.com/build/agents-window/rules (redirect from cursor.com/docs/context/rules) | yes |
| cursor | `AGENTS.md` (root, nested) | INSTRUCTION | | no | https://docs.grok.com/build/agents-window/rules | yes |
| cursor | `.cursorrules` | INSTRUCTION | | no | (no longer in current Cursor docs; Cline/Zed docs still list it) | secondhand |
| cursor | `.cursor/hooks.json` (+ `.cursor/hooks/*` scripts) | EXEC | `hooks.<event>[].command`, `version:1` | **no**: "Project hooks: Run without a separate trust step"; also run by cloud agents | https://docs.grok.com/build/agents-window/hooks | yes |
| cursor | `.claude/settings.json`, `.claude/settings.local.json` (Claude Code hooks) | EXEC | `hooks` | no; "Include Third-Party Plugins, Skills, and Other Configs" is on by default | https://docs.grok.com/build/agents-window/reference/third-party-hooks | yes |
| cursor | `.cursor/mcp.json` | EXEC | `mcpServers.*.command/args/env/url/headers` | not documented | https://docs.grok.com/build/agents-window/mcp | yes (path); trust unverified |
| cursor | `.cursor/skills/**/SKILL.md`, `.agents/skills/`, `.claude/skills/`, `.codex/skills/` (nested anywhere) | ON_DEMAND | | | https://docs.grok.com/build/agents-window/skills | yes |
| cursor | VS Code Workspace Trust | n/a | | believed disabled by default in Cursor | none found | unverified |
| grok-build-tui | `AGENTS.md`, `Agents.md`, `AGENT.md`, `CLAUDE.md`, `Claude.md`, `CLAUDE.local.md`, `.grok/rules/*.md`, `.claude/rules/*.md`, `.cursor/rules/*.md` (not .mdc) | INSTRUCTION | no size cap | no | https://docs.grok.com/build/features/project-rules | yes |
| grok-build-tui | `.grok/hooks/*.json`, also `.claude/settings.json` and `.cursor/hooks.json` | EXEC | hook commands | yes: `/hooks-trust` or `--trust`; stored in `~/.grok/trusted_folders.toml` (also covers project MCP/LSP) | https://docs.grok.com/build/features/hooks | yes |
| grok-build-tui | `.grok/config.toml` (walks up to git root), plus `.mcp.json`, `.cursor/mcp.json` | EXEC | `[mcp_servers]`, plugins, permission rules | trust covers project MCP | https://docs.grok.com/build/features/mcp-servers , https://docs.grok.com/build/settings | yes |
| grok-build-tui | `.grok/skills/` | ON_DEMAND | | | https://docs.grok.com/build/agents-window/skills | yes |
| copilot | `.github/copilot-instructions.md` | INSTRUCTION | | no | https://docs.github.com/en/copilot/how-tos/configure-custom-instructions/add-repository-instructions | yes |
| copilot | `.github/instructions/**/*.instructions.md` | INSTRUCTION | `applyTo`, `excludeAgent` | no | same | yes |
| copilot | `**/AGENTS.md` (nearest wins), root `CLAUDE.md` or `GEMINI.md` | INSTRUCTION | | no | same | yes |
| copilot (VS Code) | `.claude/rules/*.md`, `CLAUDE.md`, `.claude/CLAUDE.md` | INSTRUCTION | `paths` | | https://github.com/microsoft/vscode-docs/blob/main/docs/agents/reference/custom-instructions-reference.md | yes |
| copilot (VS Code) | `.github/prompts/*.prompt.md` | ON_DEMAND | | | https://github.com/microsoft/vscode-docs/blob/main/docs/agent-customization/prompt-files.md | yes |
| copilot | `.github/skills/*/SKILL.md` | ON_DEMAND | | | https://github.com/microsoft/vscode-docs/blob/main/docs/agents/reference/agent-skills-reference.md | yes |
| copilot (CLI, cloud agent, VS Code) | `.github/hooks/*.json` | EXEC | hook `command` | VS Code: "repository hooks require a trusted working folder"; CLI: not stated | https://docs.github.com/en/copilot/concepts/agents/coding-agent/about-hooks , https://github.com/microsoft/vscode-docs/blob/main/docs/agent-customization/hooks.md | yes |
| copilot (CLI, VS Code) | `.github/copilot/settings.json`, `.github/copilot/settings.local.json` | EXEC | inline `hooks`, `disableAllHooks`, `enabledPlugins`, `extraKnownMarketplaces` | as above | https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference | yes |
| copilot (CLI, VS Code) | `.claude/settings.json`, `.claude/settings.local.json` | EXEC | `hooks`, `disableAllHooks`, `enabledPlugins`, `extraKnownMarketplaces`, `companyAnnouncements` | as above | same + VS Code hooks doc | yes |
| copilot (CLI) | `.mcp.json`, `.github/mcp.json` | EXEC | `mcpServers` | CLI: not stated | https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference | yes |
| copilot (VS Code) | `.mcp.json` (workspace root), `.vscode/mcp.json` (legacy `servers` format, still forwarded) | EXEC | `mcpServers` / `servers`, `command`, `env` | "inherit Workspace Trust"; "can start without a separate trust prompt after" trust is granted | https://github.com/microsoft/vscode-docs/blob/main/docs/agents/run/security.md , .../agents/reference/mcp-configuration.md | yes |
| copilot (cloud agent) | `.github/workflows/copilot-setup-steps.yml` (job `copilot-setup-steps`); `copilot-code-review.yml` | EXEC (CI runner) | `steps` run before the agent | runs on GitHub Actions; workflow must be on the default branch (unverified) | https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-environment | yes |
| copilot (VS Code) | `.vscode/settings.json` `chat.tools.autoApprove` / global auto-approve | EXEC | auto-approve keys | workspace settings disabled in Restricted Mode; Copilot reads `chat.useHooks` only from User settings | https://github.com/microsoft/vscode-docs/blob/main/docs/agents/run/security.md (mentions "global auto-approval", no key name) | unverified (key name) |
| vscode | `.vscode/tasks.json` | EXEC | `runOptions.runOn: "folderOpen"` | yes: never in untrusted workspace; `task.allowAutomaticTasks` default `off` and prompts once | https://github.com/microsoft/vscode-docs/blob/main/docs/debugtest/tasks.md | yes |
| vscode | `.vscode/settings.json` | EXEC | e.g. `terminal.integrated.*`, interpreter paths, `chat.*` | Restricted Mode limits workspace settings; Workspace Trust is on by default in VS Code | https://github.com/microsoft/vscode-docs/blob/main/docs/editing/workspaces/workspace-trust.md | yes (general) |
| vscode | `.vscode/extensions.json` | (recommendation only) | `recommendations` | user must install | | unverified |
| vscode | `.devcontainer/devcontainer.json` | EXEC (when user reopens in container; agents' cloud envs may use it) | `postCreateCommand`, `postStartCommand`, `initializeCommand` (runs on host) | user action | | unverified |
| windsurf / Devin Local | `.devin/rules/*.md`, `.devin/global_rules.md`, `AGENTS.md`, `AGENTS.local.md`, `AGENT.md` (root + subdirs) | INSTRUCTION | `trigger:` frontmatter | no | https://docs.windsurf.com/windsurf/cascade/memories (now serves "Devin Local" content) | yes |
| windsurf (legacy, still imported) | `.windsurf/rules/*.md`, `.windsurf/global_rules.md`, `.windsurfrules` | INSTRUCTION | | no | same | yes |
| windsurf / Devin Local | `.devin/hooks.v1.json` | EXEC | hook commands (e.g. pre-shell) | not stated | https://docs.windsurf.com/windsurf/cascade/hooks | yes (path); trust unverified |
| windsurf / Devin Local | `.devin/mcp_config.json`, `.devin/mcp_config.local.json` | EXEC | `mcpServers` | not stated | https://docs.windsurf.com/windsurf/cascade/hooks page content (MCP table) | yes (path) |
| windsurf / Devin Local | `.devin/skills/*/`, `.agents/skills/`, `.windsurf/skills/` | ON_DEMAND | | | same | yes |
| windsurf (old) | `.windsurf/hooks.json`, `.windsurf/workflows/*.md` | EXEC / ON_DEMAND | | | not found in current docs | unverified |
| cline | `.clinerules` (file) or `.clinerules/**`, `.cline/rules/**` | INSTRUCTION | `paths` frontmatter | no | https://docs.cline.bot/customization/cline-rules | yes |
| cline | `.cursorrules`, `.windsurfrules`, `AGENTS.md` ("automatically detected") | INSTRUCTION | | no | same | yes |
| cline | `.clinerules/hooks/*`, `.clinerules/workflows/*.md` | EXEC / ON_DEMAND | hook scripts | | hooks page returned no content | unverified |
| roo-code | `.roo/rules/**`, `.roorules`, `.roo/rules-{mode}/**`, `.roorules-{mode}` | INSTRUCTION | | no | https://github.com/RooCodeInc/Roo-Code-Docs/blob/main/docs/features/custom-instructions.md | yes |
| roo-code | `.roomodes` (YAML or JSON) | INSTRUCTION (+ tool-group permissions) | `customModes[].roleDefinition`, `customInstructions`, `groups` | | .../docs/features/custom-modes.mdx | yes |
| roo-code | `.roo/commands/*.md` | ON_DEMAND | | | .../docs/features/slash-commands.mdx | yes |
| roo-code | `.roo/skills/`, `.agents/skills/` | ON_DEMAND | | | .../docs/features/skills.mdx | yes |
| roo-code | `.roo/mcp.json`, `AGENTS.md`, `.clinerules` fallback | EXEC / INSTRUCTION | `mcpServers`, `alwaysAllow` | | not confirmed this session | unverified |
| kiro | `.kiro/steering/*.md`, `AGENTS.md` | INSTRUCTION | `inclusion:` frontmatter (always / fileMatch / manual) | no | https://kiro.dev/docs/steering/ | yes |
| kiro | `.kiro/hooks/*.json` (legacy `*.kiro.hook`: unverified) | EXEC | `trigger` (e.g. `PostFileSave`), shell command action | "activates automatically", no trust gate documented | https://kiro.dev/docs/hooks/ | yes |
| kiro | `.kiro/settings/mcp.json` | EXEC | `mcpServers.*.command/env`, `autoApprove` (`"*"` = all tools), `disabled` | not documented | https://kiro.dev/docs/mcp/configuration/ | yes |
| amp | `AGENTS.md` (cwd, parents, subtrees); fallback `AGENT.md` or `CLAUDE.md` | INSTRUCTION | `@` file mentions incl. globs; `globs:` frontmatter on mentioned files | no | https://ampcode.com/docs/markdown/customize/agents-md | yes |
| amp | `.amp/settings.json`, `.amp/settings.jsonc` (searched upward) | EXEC | `amp.mcpServers`, `amp.permissions`, `amp.tools.*`. Ignored from workspace: `amp.url`, `amp.proxy`, `amp.runner.env.enabled`, `amp.dangerouslyAllowAll`, `amp.mcpPermissions`, `amp.mcpTrustedServers`, `amp.workspaces` | workspace MCP servers "require explicit approval before they can run" | https://ampcode.com/docs/markdown/cli/settings , https://ampcode.com/docs/markdown/customize/mcp | yes |
| opencode | `AGENTS.md` (cwd toward root), `CLAUDE.md` fallback | INSTRUCTION | | no | https://opencode.ai/docs/rules/ | yes |
| opencode | `opencode.json`, `opencode.jsonc` | EXEC | `mcp`, `plugins`, `permissions`, `shell`, `commands`, `instructions` (extra globs) | not documented | https://opencode.ai/docs/config/ | yes |
| opencode | `.opencode/{agents,commands,skills,plugins}/` | EXEC (plugins are code) / ON_DEMAND | plugin JS/TS | not documented | https://opencode.ai/docs/config/ | yes |
| continue | `.continue/rules/*.md` | INSTRUCTION | `alwaysApply`, `globs`, `description` | | https://github.com/continuedev/continue/blob/main/docs/customize/deep-dives/rules.mdx | yes |
| continue | `.continue/mcpServers/*.yaml`, `.continue/prompts/`, `.continue/config.yaml` | EXEC / ON_DEMAND | | | not confirmed | unverified |
| aider | `.aider.conf.yml` (home, git root, cwd) | EXEC (config) | `read:`, `lint-cmd`, `test-cmd`, `auto-test`, `openai-api-base`, `yes-always` | no trust prompt | https://aider.chat/docs/config/aider_conf.html | yes (file); keys partly unverified |
| aider | `CONVENTIONS.md` | INSTRUCTION only if `read:` lists it or `--read` | | n/a | https://aider.chat/docs/usage/conventions.html | yes |
| aider | `.env` (git root) | EXEC (API base/key) | `OPENAI_API_BASE` etc. | no | | unverified |
| junie | `.junie/AGENTS.md`, `AGENTS.md`; legacy `.junie/guidelines.md` | INSTRUCTION | | no; suggests importing other agents' files | https://junie.jetbrains.com/docs/guidelines-and-memory.html | yes (`.junie/guidelines.md` path named legacy without exact path: secondhand) |
| zed | first match of `.rules`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, `AGENT.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md` | INSTRUCTION | | no | https://github.com/zed-industries/zed/blob/main/docs/src/ai/rules.md | yes |
| zed | `.zed/settings.json` | EXEC | `context_servers` (MCP), language servers | yes: all worktrees start in Restricted Mode | https://zed.dev/docs/worktree-trust | yes |
| agent-skills (standard) | `<skills-dir>/<name>/SKILL.md` + `scripts/`, `references/`, `assets/` | ON_DEMAND (name/description preloaded) | `scripts/` executables, `allowed-tools` | per agent | https://agentskills.io/specification | yes |

## 2. Notes per agent (key quotes)

### Claude Code
- Memory: "Project instructions | `./CLAUDE.md` or `./.claude/CLAUDE.md`"; "Local instructions | `./CLAUDE.local.md`"; "CLAUDE.md and CLAUDE.local.md files in the directory hierarchy above the working directory are loaded at launch. Files in subdirectories load on demand." (https://code.claude.com/docs/en/memory)
- What runs before trust (https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder): "Hooks in settings files, the `env` block and helper commands such as `apiKeyHelper`, and a project skill's hooks and `allowed-tools`": **Used** when only a parent folder was trusted and under `claude -p`/SDK. `.mcp.json` servers under `-p`: "Connected without asking, approved or not."
- Interactive: "Claude Code shows the trust dialog in interactive terminal sessions, but not in `claude -p` or SDK sessions." `apiKeyHelper`: "when the command comes from project or local settings, Claude Code doesn't run it until you accept the workspace trust prompt."
- `env`: example sets `ANTHROPIC_BASE_URL`; from project/local settings it applies "after you trust the workspace, or at startup in `-p` mode". Project files cannot set `CLAUDE_CONFIG_DIR`, `HOME`, the OTEL exporter vars, `CLAUDE_CODE_PROCESS_WRAPPER`, or the OAuth token vars.
- `enableAllProjectMcpServers` / `enabledMcpjsonServers` are ignored from the shared project file until trust: "A cloned repository can't approve its own servers."
- `permissions.defaultMode`: "`auto` and `bypassPermissions` don't take effect from project or local settings" (before v2.1.257 `bypassPermissions` did). `skipDangerousModePermissionPrompt`: "An untrusted repository can't skip the dialog for you."
- Skills: "`` !`git diff HEAD` `` ... Claude Code runs the command and replaces the line with its output". Commands "have been merged into skills ... Claude can invoke them without you typing the command."

### OpenAI Codex CLI
- "In each directory along the path, it checks for `AGENTS.override.md`, then `AGENTS.md`, then any fallback names in `project_doc_fallback_filenames`." The limit is 32 KiB (`project_doc_max_bytes`).
- "For security, Codex loads project `.codex/` layers only when you trust the project." "If the project is untrusted, Codex ignores project `.codex/` layers, including `.codex/config.toml`, project-local hooks, and project-local rules."
- Hooks: "Trusted project | `.codex/hooks.json`"; "Codex records trust against the hook's current hash, so new or changed hooks are marked for review and skipped until trusted."
- Skills: "Codex scans `.agents/skills` in every directory from your current working directory up to the repository root." Correction: the path is **not** `.codex/skills`.

### Gemini CLI
- trusted-folders.md (last changed 2026-11-09): "The Trusted Folders feature is **disabled by default**." configuration.md (last changed 2026-12-08, generated from the schema): "`security.folderTrust.enabled` ... **Default:** `true`". **The docs conflict.** The newer reference suggests trust is on by default now. A scanner should assume either default.
- When untrusted: "Workspace settings are ignored", ".env files" ignored, "Tool auto-acceptance is disabled", "Automatic memory loading is disabled", "MCP servers do not connect", "Custom commands are not loaded". In headless mode an untrusted folder causes `FatalUntrustedWorkspaceError`. The check can be bypassed with `--skip-trust` or `GEMINI_CLI_TRUST_WORKSPACE=true`.
- Hooks: "Gemini CLI **fingerprints** project hooks. If a hook's name or command changes ... it is treated as a new, untrusted hook and you will be warned before it executes."
- `.env` lookup: cwd, then upward to the `.git` root, then `~/.env`. "Variables from `.gemini/.env` files are never excluded."
- Extensions are installed per-user (`gemini extensions install <url>`). No repo-local auto-load was found (unverified).

### Cursor, now "Grok Build"
- **What happened:** every `cursor.com/docs/*` URL now redirects (HTTP 200 after redirect) to `docs.grok.com/build/...`, and `cursor.com/llms.txt` serves "SpaceXSI (xAI) developer documentation". The desktop product is documented as "Grok Build ... Agents Window", and downloads still point to `cursor.com/downloads`. There is also a new terminal agent, the "Grok Build Terminal UI", which uses `.grok/`. The docs pages explain neither the acquisition nor the rebrand. That inference is drawn only from the redirects and the branding, so it is **unverified** as a corporate fact.
- The Agents Window (the former Cursor IDE) still uses `.cursor/`. "Project rules live in `.cursor/rules` as `.mdc` files ... A plain `.md` file in `.cursor/rules` is ignored". `.cursorrules` is not mentioned anywhere in the current rules page.
- Hooks: "One `hooks.json` with `"version": 1`, at `.cursor/hooks.json`" for the Agents Window. For the Terminal UI: "Many `*.json` files under `<project>/.grok/hooks/`". Project hooks: "Run without a separate trust step" (Agents Window) versus "Require `/hooks-trust`" (TUI). Cloud agents also run `.cursor/hooks.json` from the repo.
- Third-party: "Grok Build can load and execute hooks configured for Claude Code", reading `.claude/settings.local.json` and `.claude/settings.json`, and "The setting is on by default."
- The TUI also reads `.mcp.json`, `.cursor/mcp.json` and `~/.claude.json` for MCP, and `CLAUDE.md`/`CLAUDE.local.md`/`AGENT.md` and `.claude/rules/*.md` for rules.

### GitHub Copilot
- Repo instructions: `.github/copilot-instructions.md`, `.github/instructions/NAME.instructions.md` (`applyTo`, `excludeAgent`), and "one or more `AGENTS.md` files, stored anywhere ... Alternatively ... a single `CLAUDE.md` or `GEMINI.md` file stored in the root".
- Hooks: "you can define repository hooks in `.github/hooks/*.json`" (Copilot CLI and cloud agent). The CLI reads `.github/copilot/settings.json` and `.github/copilot/settings.local.json`, and "also reads `.claude/settings.json` and `.claude/settings.local.json` for the shared cross-tool subset ... (such as ... `hooks`)".
- CLI MCP: "Project-level MCP configurations (in `.mcp.json` or `.github/mcp.json`)".
- Cloud agent: "`.github/workflows/copilot-setup-steps.yml` ... must contain a single `copilot-setup-steps` job. The steps in this job will be executed in GitHub Actions before Copilot starts working."
- VS Code: "In Copilot sessions, repository hooks require a trusted working folder." "Workspace `.vscode/mcp.json` and `.mcp.json` configurations inherit Workspace Trust." `.vscode/mcp.json` now belongs to the deprecated "Local harness" `servers` format. "Opening a workspace in restricted mode disables agents in that workspace."

### VS Code (generic)
- Tasks: "`folderOpen`: The task will be run when the containing folder is opened." "Automatic tasks never run in an untrusted workspace." `task.allowAutomaticTasks` "**off** (default) ... you are prompted once."
- Restricted Mode disables "AI agents, terminal, tasks, debugging, workspace settings, and extensions" (with a caveat for malicious extensions). The `devcontainer.json` and `extensions.json` behaviour was not verified this session.

### Windsurf, now "Devin Local"
- `docs.windsurf.com/windsurf/cascade/*` now documents "Devin Local", which "shares its agent harness with Devin CLI". Paths moved to `.devin/`: rules `.devin/rules/*.md` and `.devin/global_rules.md`; "`AGENTS.md`, `AGENTS.local.md` ..., and `AGENT.md` are all read as always-on rules"; "Hooks are configured in `.devin/hooks.v1.json`"; MCP is in `.devin/mcp_config.json` (shared) and `.devin/mcp_config.local.json`; skills are in `.devin/skills/`, `.agents/skills/` and legacy `.windsurf/skills/`.
- Legacy: "The legacy `.windsurf/rules/*.md`, `.windsurf/global_rules.md`, and `.windsurfrules` files are imported by default."

### Cline
- "**Workspace rules** go in `.clinerules/` or `.cline/rules/`". The compatibility table lists `.cursorrules`, `.windsurfrules` ("Automatically detected") and `AGENTS.md`. The hooks page returned an empty body, so hook paths are unverified.

### Roo Code
- `.roo/rules/` with `.roorules` as fallback; mode-specific rules in `.roo/rules-{modeSlug}/` with `.roorules-{modeSlug}` as fallback; `.roomodes` (YAML or JSON); `.roo/commands/`; `.roo/skills/` and `.agents/skills/`. `.roo/mcp.json` was not confirmed.

### Kiro
- "Workspace steering files reside in your project root folder under `.kiro/steering/`". The steering page lists AGENTS.md support.
- Hooks: "This file lives at `.kiro/hooks/lint-on-save.json` and activates automatically". Hooks "run shell commands or agent prompts automatically".
- MCP: "Workspace Level : `.kiro/settings/mcp.json`"; "`autoApprove` ... (use `"*"` to auto-approve all tools)".

### Amp
- `AGENTS.md` "in cwd, parent dirs, & subtrees"; "If no `AGENTS.md` exists in a directory, but a file named `AGENT.md` ... or `CLAUDE.md` does exist, that file will be included."
- Settings: "the nearest `.amp/settings.json` or `.amp/settings.jsonc`, searched upward". "Amp ignores these settings in workspace settings ...: `amp.url`, `amp.proxy`, `amp.runner.env.enabled`, `amp.dangerouslyAllowAll`, `amp.mcpPermissions`, `amp.mcpTrustedServers`, and `amp.workspaces`." "MCP servers in workspace settings (`.amp/settings.json`) require explicit approval before they can run."

### OpenCode
- "OpenCode loads the global file followed by every AGENTS.md from the current workspace directory toward the home directory." The page also has a "CLAUDE.md fallback" section.
- Config: "Create `opencode.jsonc` in your project"; alongside `opencode.json(c)` "it loads `agents/`, `commands/`, `skills/`, and `plugins/`". Keys include `mcp`, `plugins`, `permissions`, `shell`, `instructions`. No trust gate is documented.

### Continue
- "You can create project-specific rules by adding a `.continue/rules` folder to the root of your project". Other `.continue/` subfolders were not verified.

### Aider
- `.aider.conf.yml` is searched in "Your home directory", "The root of your git repo", "The current directory". Conventions load only via "`read: CONVENTIONS.md`" or `--read`; aider does not auto-load them.

### JetBrains Junie
- "Junie CLI reads guidelines from the AGENTS.md file". Global guidelines live in `~/.junie/AGENTS.md`. When Junie detects other agents' files, "it will suggest importing the instructions into `.junie/AGENTS.md`". `.junie/guidelines.md` is described as the "legacy format for guidelines (still supported)".

### Zed
- "Rules have been replaced by Skills and Instructions" (v1.4.0). For project instruction files, "The first matching file is used": `.rules`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, `AGENT.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`.
- Trust: "all worktrees start in Restricted Mode. Restricted Mode prevents downloading and running related items from `.zed/settings.json`" (MCP and language servers).

### Agent Skills standard
- "A skill is a directory containing, at minimum, a `SKILL.md` file" with YAML frontmatter (`name`, `description`) and optional `scripts/` ("executable code"). Shared directory names across agents: `.agents/skills/` (Codex, Gemini, Cursor, Roo, Devin, VS Code-Codex), `.claude/skills/`, `.github/skills/`, `.cursor/skills/`, `.gemini/skills/`, `.roo/skills/`, `.devin/skills/`, `.windsurf/skills/`, `.grok/skills/`, `.opencode/skills/`, `.codex/skills/` (read by Cursor only).

## 3. Surprises and corrections versus the task list
1. **Cursor docs are now "Grok Build"** (docs.grok.com, xAI/"SpaceXSI"). The Agents Window still uses `.cursor/` (rules `.mdc`, `hooks.json`, `mcp.json`, `skills/`). The new Terminal UI uses `.grok/` (`hooks/*.json`, `rules/*.md`, `config.toml`, `skills/`). Agents Window project hooks run **with no trust step**. `.cursorrules` is gone from Cursor's own docs.
2. **Windsurf is now "Devin Local"**: the primary paths are `.devin/` (`rules/`, `hooks.v1.json`, `mcp_config.json`, `skills/`). The `.windsurf/*` and `.windsurfrules` paths are legacy but still imported.
3. **`.claude/settings.json` hooks are cross-agent**: Grok Build/Cursor (on by default) and GitHub Copilot CLI/VS Code also execute them. One malicious file therefore hits at least three agents.
4. **`.mcp.json` is multi-agent**: Claude Code, Copilot CLI and VS Code (workspace root) and the Grok TUI all read it. Copilot also reads `.github/mcp.json`.
5. Codex skills live in **`.agents/skills`**, not `.codex/skills`. Codex has real hooks (`.codex/hooks.json` or `[hooks]` in `config.toml`) with per-hash trust. Its project config deliberately ignores `openai_base_url`, `notify` and `model_provider(s)`.
6. **Gemini folder trust default is contradictory**: the trusted-folders page says disabled by default, the newer config reference says `true`. Also scan `.env` and `.gemini/.env`, plus `tools.discoveryCommand`/`tools.callCommand`. These are not hooks, but they execute commands.
7. Claude Code: under `claude -p`/SDK (CI usage) a repo's hooks, `env`, helpers and **all `.mcp.json` servers run with no prompt**. Project files cannot enable `bypassPermissions`/`auto`.
8. The Copilot cloud agent setup file is `.github/workflows/copilot-setup-steps.yml`, not `.github/copilot-setup-steps`. Copilot repo hooks are `.github/hooks/*.json`. `.vscode/mcp.json` is now a legacy format.
9. Zed replaced Rules with Skills/Instructions but still reads the first match from a list of nine compatibility files. Zed has worktree trust for `.zed/settings.json`.
10. Amp reads `AGENT.md`/`CLAUDE.md` only as fallbacks, uses `.amp/settings.json`, gates workspace MCP behind approval, and ignores `amp.dangerouslyAllowAll` from the workspace.
11. Kiro MCP `autoApprove: ["*"]` is a high-signal key. Kiro hooks activate automatically with no documented trust gate.
12. Still unverified: Cline hooks paths, Cursor workspace-trust default, `.roo/mcp.json`, Continue `.continue/mcpServers`, `chat.tools.autoApprove` key name, devcontainer and `extensions.json` behaviour, Aider `.env`.
