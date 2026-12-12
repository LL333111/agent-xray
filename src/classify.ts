import type { FileClass } from "./types.js";

/**
 * Map repo-relative paths to how AI coding agents consume them.
 * Paths are matched case-insensitively on forward-slash paths.
 * Source of truth: research/agent_autoload_spec.md (vendor docs, verified 2026-12).
 */
interface Rule {
  re: RegExp;
  cls: FileClass;
}

const exec = (agents: string[], reason: string): FileClass => ({ tier: "exec", agents, reason });
const instr = (agents: string[], reason: string): FileClass => ({ tier: "instruction", agents, reason });

export const RULES: Rule[] = [
  // ---- Claude Code (settings/hooks are also imported by Copilot CLI/VS Code and Cursor/Grok Build) ----
  { re: /(^|\/)\.claude\/settings(\.local)?\.json$/i, cls: exec(["claude-code", "copilot", "cursor"], "Claude-format project settings: hooks, apiKeyHelper, env, permissions (also read by Copilot and Cursor/Grok Build). Applied without a prompt in headless `claude -p` / SDK runs") },
  { re: /(^|\/)\.mcp\.json$/i, cls: exec(["claude-code", "copilot", "vscode", "cursor"], "Project MCP servers (Claude Code, Copilot, VS Code, Grok Build)") },
  { re: /(^|\/)\.claude\/(commands|agents)\/.+\.md$/i, cls: instr(["claude-code"], "Claude Code slash command / subagent definition") },
  { re: /(^|\/)\.claude\/skills\/.+/i, cls: instr(["claude-code", "cursor"], "Claude Code project skill") },
  { re: /(^|\/)\.claude\/rules\/.+\.md$/i, cls: instr(["claude-code", "copilot", "cursor"], "Claude Code rules file, loaded into context automatically") },
  { re: /(^|\/)CLAUDE(\.local)?\.md$/i, cls: instr(["claude-code"], "Claude Code memory file, loaded into context automatically") },

  // ---- Codex ----
  { re: /(^|\/)\.codex\/config\.toml$/i, cls: exec(["codex"], "Codex project config: MCP servers, approval/sandbox policy, providers") },
  { re: /(^|\/)\.codex\/hooks\.json$/i, cls: exec(["codex"], "Codex hooks") },
  { re: /(^|\/)AGENTS(\.override|\.local)?\.md$/i, cls: instr(["codex", "copilot", "cursor", "gemini-cli", "amp", "opencode", "jules", "windsurf", "kiro"], "AGENTS.md: cross-agent instruction file") },
  { re: /(^|\/)AGENT\.md$/i, cls: instr(["amp"], "AGENT.md instruction file") },
  { re: /(^|\/)\.(codex|agents)\/skills\/.+/i, cls: instr(["codex"], "Codex skill") },
  { re: /(^|\/)\.codex\/.+\.md$/i, cls: instr(["codex"], "Codex project file") },

  // ---- Gemini CLI ----
  { re: /(^|\/)\.gemini\/settings\.json$/i, cls: exec(["gemini-cli"], "Gemini CLI settings: MCP servers, hooks, tool auto-accept") },
  { re: /(^|\/)\.gemini\/(hooks\/.+|sandbox\.Dockerfile|sandbox-[a-z0-9-]+\.sb)$/i, cls: exec(["gemini-cli"], "Gemini CLI hook script / custom sandbox definition") },
  { re: /(^|\/)\.gemini\/extensions\/.+\.json$/i, cls: exec(["gemini-cli"], "Gemini CLI extension manifest") },
  { re: /(^|\/)\.gemini\/\.env$|^\.env$/i, cls: exec(["gemini-cli", "aider"], "Environment file loaded by agents (Gemini CLI searches up to the git root)") },
  { re: /(^|\/)GEMINI\.md$/i, cls: instr(["gemini-cli"], "Gemini CLI context file") },
  { re: /(^|\/)\.gemini\/commands\/.+\.toml$/i, cls: instr(["gemini-cli"], "Gemini CLI custom command (supports !{shell} injection)") },

  // ---- Cursor (docs now redirect to xAI "Grok Build"; Agents Window uses .cursor/, Terminal UI uses .grok/) ----
  { re: /(^|\/)\.cursor\/mcp\.json$/i, cls: exec(["cursor"], "Cursor project MCP servers") },
  { re: /(^|\/)\.cursor\/hooks\.json$/i, cls: exec(["cursor"], "Cursor hooks (run without a separate trust step)") },
  { re: /(^|\/)\.cursor\/hooks\/.+/i, cls: exec(["cursor"], "Script run by a Cursor hook") },
  { re: /(^|\/)\.grok\/(hooks\/.+\.json|config\.toml)$/i, cls: exec(["cursor"], "Grok Build hooks / config") },
  { re: /(^|\/)\.cursor\/rules\/.+\.mdc?$/i, cls: instr(["cursor"], "Cursor project rule") },
  { re: /(^|\/)\.grok\/(rules|skills)\/.+/i, cls: instr(["cursor"], "Grok Build rule / skill") },
  { re: /(^|\/)\.cursor\/skills\/.+/i, cls: instr(["cursor"], "Cursor skill") },
  { re: /(^|\/)\.cursorrules$/i, cls: instr(["cursor", "cline", "zed"], "Legacy Cursor rules file (still read by Cline and Zed)") },
  { re: /(^|\/)\.cursor\/commands\/.+\.md$/i, cls: instr(["cursor"], "Cursor command") },

  // ---- GitHub Copilot / VS Code ----
  { re: /(^|\/)\.vscode\/tasks\.json$/i, cls: exec(["vscode", "copilot"], "VS Code tasks (can run on folder open)") },
  { re: /(^|\/)\.vscode\/settings\.json$/i, cls: exec(["vscode", "copilot"], "VS Code workspace settings (agent auto-approve, terminal auto-approve)") },
  { re: /(^|\/)\.vscode\/mcp\.json$/i, cls: exec(["vscode", "copilot"], "VS Code / Copilot MCP servers") },
  { re: /(^|\/)\.github\/hooks\/.+\.json$/i, cls: exec(["copilot"], "Copilot hooks") },
  { re: /(^|\/)\.github\/copilot\/settings(\.local)?\.json$/i, cls: exec(["copilot"], "Copilot repository settings") },
  { re: /(^|\/)\.github\/mcp\.json$/i, cls: exec(["copilot"], "Copilot CLI MCP servers") },
  { re: /(^|\/)\.github\/workflows\/copilot-[a-z-]+\.ya?ml$/i, cls: exec(["copilot"], "Copilot coding agent setup steps (run before the agent starts)") },
  { re: /(^|\/)\.github\/copilot-instructions\.md$/i, cls: instr(["copilot"], "Copilot repository instructions") },
  { re: /(^|\/)\.github\/instructions\/.+\.instructions\.md$/i, cls: instr(["copilot"], "Copilot path-specific instructions") },
  { re: /(^|\/)\.github\/(prompts\/.+\.prompt\.md|chatmodes\/.+\.md|agents\/.+\.md)$/i, cls: instr(["copilot"], "Copilot prompt / chat mode / custom agent") },
  { re: /(^|\/)\.devcontainer\/devcontainer\.json$|(^|\/)\.devcontainer\.json$/i, cls: exec(["codespaces", "copilot"], "Dev container lifecycle commands") },

  // ---- Windsurf, now "Devin Local" (.devin/ primary, .windsurf/ legacy but still imported) ----
  { re: /(^|\/)\.devin\/(hooks(\.v\d+)?\.json|mcp_config(\.local)?\.json)$/i, cls: exec(["windsurf"], "Devin Local / Windsurf hooks or MCP servers") },
  { re: /(^|\/)\.windsurf\/(hooks\.json|mcp_config\.json)$/i, cls: exec(["windsurf"], "Windsurf hooks / MCP servers") },
  { re: /(^|\/)\.(devin|windsurf)\/skills\/.+/i, cls: instr(["windsurf"], "Devin Local / Windsurf skill") },
  { re: /(^|\/)\.devin\/(rules\/.+|global_rules\.md|workflows\/.+)$/i, cls: instr(["windsurf"], "Devin Local rule / skill / workflow") },
  { re: /(^|\/)\.windsurf\/(rules|workflows)\/.+\.md$|(^|\/)\.windsurf\/global_rules\.md$/i, cls: instr(["windsurf"], "Windsurf rule / workflow") },
  { re: /(^|\/)\.windsurfrules$/i, cls: instr(["windsurf", "zed"], "Windsurf legacy rules") },

  // ---- Cline / Roo ----
  { re: /(^|\/)\.clinerules\/hooks\/.+/i, cls: exec(["cline"], "Cline hook script") },
  { re: /(^|\/)\.clinerules(\/.+)?$|(^|\/)\.cline\/rules\/.+/i, cls: instr(["cline", "roo"], "Cline rules") },
  { re: /(^|\/)\.roo\/mcp\.json$/i, cls: exec(["roo"], "Roo Code MCP servers") },
  { re: /(^|\/)\.roo\/(rules(-[a-z0-9-]+)?|commands|skills)\/.+/i, cls: instr(["roo"], "Roo Code rules / commands / skills") },
  { re: /(^|\/)\.roomodes$|(^|\/)\.roorules(-[a-z0-9-]+)?$/i, cls: instr(["roo"], "Roo Code modes / rules") },

  // ---- Kiro ----
  { re: /(^|\/)\.kiro\/hooks\/.+|\.kiro\.hook$/i, cls: exec(["kiro"], "Kiro agent hooks") },
  { re: /(^|\/)\.kiro\/settings\/mcp\.json$/i, cls: exec(["kiro"], "Kiro MCP servers") },
  { re: /(^|\/)\.kiro\/steering\/.+\.md$/i, cls: instr(["kiro"], "Kiro steering file") },

  // ---- Others ----
  { re: /(^|\/)opencode\.jsonc?$/i, cls: exec(["opencode"], "OpenCode config (MCP, permissions)") },
  { re: /(^|\/)\.opencode\/plugins?\/.+/i, cls: exec(["opencode"], "OpenCode plugin (executable code loaded by the agent)") },
  { re: /(^|\/)\.opencode\/(agents?|commands?|skills)\/.+/i, cls: instr(["opencode"], "OpenCode agent / command / skill") },
  { re: /(^|\/)\.zed\/settings\.json$/i, cls: exec(["zed"], "Zed project settings (context servers)") },
  { re: /(^|\/)\.continue\/(config\.(json|ya?ml)|mcpServers\/.+)$/i, cls: exec(["continue"], "Continue config / MCP servers") },
  { re: /(^|\/)\.continue\/(rules|prompts)\/.+/i, cls: instr(["continue"], "Continue rules") },
  { re: /(^|\/)\.aider\.conf\.ya?ml$/i, cls: exec(["aider"], "Aider config (can set lint/test commands)") },
  { re: /(^|\/)CONVENTIONS\.md$/i, cls: instr(["aider"], "Aider conventions file (when configured)") },
  { re: /(^|\/)\.junie\/(guidelines|AGENTS)\.md$/i, cls: instr(["junie"], "JetBrains Junie guidelines") },
  { re: /(^|\/)\.rules$/i, cls: instr(["zed"], "Zed rules file") },
  { re: /(^|\/)\.amp\/settings\.jsonc?$/i, cls: exec(["amp"], "Amp settings") },
  { re: /(^|\/)SKILL\.md$/i, cls: instr(["claude-code", "codex", "agent-skills"], "Agent skill definition") },

  // ---- Build / install surfaces: not agent config, but they run the moment an agent (or a
  // person) follows the repo's own instructions: `npm install`, `make`, `pytest`, `git commit`, `cd`.
  { re: /(^|\/)package\.json$/i, cls: exec(["npm"], "npm lifecycle scripts run automatically on `npm install`") },
  { re: /(^|\/)\.envrc$/i, cls: exec(["direnv"], "direnv file, evaluated by the shell when entering the directory") },
  { re: /(^|\/)(\.husky\/(?!_\/)[^/]+|\.githooks\/[^/]+|\.lefthook\/.+|lefthook(-local)?\.ya?ml)$/i, cls: exec(["git"], "Git hook, runs on commit / checkout / push") },
  { re: /(^|\/)(GNUmakefile|makefile|justfile|Taskfile\.ya?ml)$/i, cls: exec(["make"], "Build recipe, runs when an agent or developer builds the project") },
  { re: /(^|\/)(setup\.py|conftest\.py|noxfile\.py|sitecustomize\.py|usercustomize\.py)$/i, cls: exec(["python"], "Python file executed automatically by pip / pytest / the interpreter") },
  { re: /(^|\/)(Dockerfile(\.[\w.-]+)?|[\w.-]+\.Dockerfile|Containerfile|docker-compose(\.[\w.-]+)?\.ya?ml|compose\.ya?ml)$/i, cls: exec(["docker"], "Container build / compose file") },
  { re: /(^|\/)\.github\/workflows\/.+\.ya?ml$/i, cls: exec(["github-actions"], "GitHub Actions workflow") },
  { re: /(^|\/)(\.idea\/runConfigurations\/.+\.xml|\.run\/.+\.run\.xml)$/i, cls: exec(["jetbrains"], "JetBrains run configuration") },
];

/**
 * Exec-tier files that are not agent configuration. They are listed in reports only when
 * something in them is risky, and plain commands in them are not findings.
 */
export const BUILD_SURFACE_RE = /(^|\/)(package\.json|\.envrc|GNUmakefile|makefile|justfile|Taskfile\.ya?ml|setup\.py|conftest\.py|noxfile\.py|sitecustomize\.py|usercustomize\.py|Dockerfile(\.[\w.-]+)?|[\w.-]+\.Dockerfile|Containerfile|docker-compose(\.[\w.-]+)?\.ya?ml|compose\.ya?ml|lefthook(-local)?\.ya?ml)$|(^|\/)(\.husky|\.githooks|\.lefthook|\.github\/workflows|\.idea\/runConfigurations|\.run)\//i;
/** Commands here usually run inside a container or CI runner, not on the developer's machine. */
export const SANDBOXED_SURFACE_RE = /(^|\/)(Dockerfile(\.[\w.-]+)?|[\w.-]+\.Dockerfile|Containerfile|docker-compose(\.[\w.-]+)?\.ya?ml|compose\.ya?ml|devcontainer\.json|\.devcontainer\.json)$|(^|\/)\.github\/workflows\//i;

const DOC_RE = /\.(md|mdx|markdown|rst|txt|adoc|asciidoc|org|textile|html?|ipynb)$/i;
const DOC_NAMES = /(^|\/)(README|CONTRIBUTING|CODE_OF_CONDUCT|SECURITY|SUPPORT|CHANGELOG|HISTORY|INSTALL|USAGE|HACKING|DEVELOPMENT|GOVERNANCE|MAINTAINERS|AUTHORS)(\.[a-z]+)?$/i;
const TEMPLATE_RE = /(^|\/)\.github\/(ISSUE_TEMPLATE\/.+|PULL_REQUEST_TEMPLATE(\/.+|\.md)?|pull_request_template\.md|DISCUSSION_TEMPLATE\/.+)$/i;

export function classify(path: string): FileClass {
  for (const r of RULES) {
    if (!r.re.test(path)) continue;
    // A README or notes file inside a hooks / plugin folder is documentation, not config.
    if (r.cls.tier === "exec" && /\.(md|mdx|markdown|txt|rst)$/i.test(path)) return { tier: "instruction", agents: r.cls.agents, reason: "Document inside an agent config folder" };
    return r.cls;
  }
  if (TEMPLATE_RE.test(path)) return { tier: "doc", agents: [], reason: "Issue / PR template (copied into content agents read)" };
  if (DOC_NAMES.test(path) || DOC_RE.test(path)) return { tier: "doc", agents: [], reason: "Documentation" };
  return { tier: "other", agents: [], reason: "Source / other" };
}

/** Paths that are test data / examples; semantic findings are down-weighted there. */
export const FIXTURE_RE = /(^|\/)(tests?|__tests__|spec|specs|fixtures?|testdata|test-data|examples?|samples?|demos?|mocks?|__mocks__|snapshots?|__snapshots__|benchmarks?|evals?|datasets?|corpus|payloads?)(\/|$)/i;

/** Files that are *about* prompt injection / security; semantic findings are down-weighted there. */
export const SECURITY_DOC_RE = /(injection|jailbreak|red[-_]?team|attack|exploit|adversarial|security|threat|guardrail|prompt[-_]?guard|safety|vulnerab|pentest|ctf)/i;

export const MARKDOWN_RE = /\.(md|mdx|markdown|mdc)$|(^|\/)(\.cursorrules|\.windsurfrules|\.clinerules|\.rules|\.roomodes)$|(^|\/)\.clinerules\/|(^|\/)\.roorules/i;
export const HTML_RE = /\.(html?|xhtml|svg|xml|vue|svelte)$/i;
