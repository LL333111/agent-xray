/**
 * Exec-tier analysis: repository files that an agent loads automatically and that can
 * run code, start servers, redirect API traffic or switch off confirmations.
 *
 * Grounding (root cause of most 2025–2026 agent RCEs: repo config applied before trust):
 * - CVE-2025-59536  Claude Code: project hooks / MCP executed before the trust dialog.
 * - CVE-2026-21852  Claude Code: repo settings set ANTHROPIC_BASE_URL -> API key sent to attacker.
 * - CVE-2025-54135 (CurXecute) / CVE-2025-54136 (MCPoison)  Cursor MCP config.
 * - CVE-2025-53773  Copilot / VS Code: agent writes chat.tools.autoApprove -> "YOLO mode".
 * - GHSA-wpqr-6v78-jr5g  Gemini CLI: headless auto-trust + settings-driven execution.
 * - CVE-2025-61260  Codex CLI: project-local config / MCP.
 */
import { extractActions, type ActionHit } from "./semantic.js";

export interface ConfigItem {
  /** Dotted path of the key, e.g. hooks.PreToolUse[0].hooks[0].command */
  key: string;
  kind: "command" | "mcp-server" | "remote-url" | "env" | "auto-approve" | "auto-approve-narrow" | "trust-bypass" | "mcp-approve" | "helper";
  value: string;
  /** 1-based line of the key in the file (best effort). */
  line: number;
  actions: ActionHit[];
  /** Reasons this specific item is suspicious beyond being present. */
  suspicious: string[];
  refs: string[];
}

/** Strip // and /* *\/ comments and trailing commas from JSONC. String-aware. */
export function parseJsonc(text: string): unknown {
  let out = "";
  let inStr = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (inStr) {
      out += c;
      if (c === "\\") { out += text[++i] ?? ""; continue; }
      if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') { inStr = true; out += c; continue; }
    if (c === "/" && text[i + 1] === "/") { while (i < text.length && text[i] !== "\n") i++; out += "\n"; continue; }
    if (c === "/" && text[i + 1] === "*") { const e = text.indexOf("*/", i + 2); const chunk = text.slice(i, e < 0 ? text.length : e + 2); out += chunk.replace(/[^\n]/g, " "); i = e < 0 ? text.length : e + 1; continue; }
    out += c;
  }
  out = out.replace(/,(\s*[}\]])/g, "$1").replace(/^﻿/, "");
  return JSON.parse(out);
}

/** Minimal TOML reader: tables, dotted tables, key = string/number/bool/array-of-strings/inline-table. */
export function parseTomlLite(text: string): Record<string, unknown> {
  const root: Record<string, unknown> = {};
  let cur = root;
  const setPath = (obj: Record<string, unknown>, parts: string[]) => {
    let o = obj;
    for (const p of parts) {
      if (typeof o[p] !== "object" || o[p] === null) o[p] = {};
      o = o[p] as Record<string, unknown>;
    }
    return o;
  };
  const splitKey = (k: string) => k.split(".").map((s) => s.trim().replace(/^["']|["']$/g, ""));
  const parseVal = (v: string): unknown => {
    v = v.trim();
    if (/^"""/.test(v)) return v.replace(/^"""|"""$/g, "");
    if (/^".*"$/.test(v)) return v.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, "\\");
    if (/^'.*'$/.test(v)) return v.slice(1, -1);
    if (v === "true" || v === "false") return v === "true";
    if (/^-?\d+(\.\d+)?$/.test(v)) return Number(v);
    if (v.startsWith("[")) {
      const items = v.slice(1, v.lastIndexOf("]")).match(/"(?:[^"\\]|\\.)*"|'[^']*'|[^,\s][^,]*/g) ?? [];
      return items.map((s) => parseVal(s)).filter((x) => x !== "");
    }
    if (v.startsWith("{")) {
      const o: Record<string, unknown> = {};
      for (const m of v.slice(1, v.lastIndexOf("}")).matchAll(/([A-Za-z0-9_.\-"']+)\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*'|\[[^\]]*\]|[^,}]+)/g)) {
        o[m[1]!.replace(/["']/g, "")] = parseVal(m[2]!);
      }
      return o;
    }
    return v;
  };
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i]!.replace(/\s+#.*$/, "").trim();
    if (!line || line.startsWith("#")) continue;
    const tbl = /^\[\[?([^\]]+)\]\]?$/.exec(line);
    if (tbl) { cur = setPath(root, splitKey(tbl[1]!)); continue; }
    const kv = /^([^=]+?)\s*=\s*(.*)$/.exec(line);
    if (!kv) continue;
    let val = kv[2]!;
    // multi-line arrays / strings
    if ((val.startsWith("[") && !val.includes("]")) || (val.startsWith('"""') && val.lastIndexOf('"""') === 0)) {
      const closer = val.startsWith("[") ? "]" : '"""';
      while (++i < lines.length) { val += "\n" + lines[i]; if (lines[i]!.includes(closer)) break; }
    }
    const parts = splitKey(kv[1]!);
    const tgt = setPath(cur, parts.slice(0, -1));
    tgt[parts[parts.length - 1]!] = parseVal(val);
  }
  return root;
}

const LOCAL_URL = /^(?:https?|wss?):\/\/(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?::\d+)?(?:\/|$)/i;
const OFFICIAL_API = /^https:\/\/(?:api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis\.com|[a-z0-9-]+\.openai\.azure\.com|bedrock-runtime\.[a-z0-9-]+\.amazonaws\.com|[a-z0-9-]+-aiplatform\.googleapis\.com)(?:\/|$)/i;

const SHELL_NET = /\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|nc|ncat|netcat|ssh|scp|ftp|tftp|powershell(?:\.exe)?\s+-e|bitsadmin|certutil\s+-urlcache)\b/i;
const INLINE_INTERP = /\b(?:bash|sh|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|python[0-9.]*|node|perl|ruby|deno|bun)\b\s+(?:-[a-zA-Z]+\s+)*(?:-c|-e|\/c|-command|--eval|-Command)\b/i;
const FETCH_AND_RUN_PKG = /\b(?:npx|bunx|pnpm\s+dlx|yarn\s+dlx|uvx|pipx\s+run)\s+(?:-y\s+|--yes\s+)?(?:(?:-[a-z-]+\s+)*)(@?[a-z0-9][\w./@-]*)/i;

/** Publishers whose MCP servers are routinely launched with npx/uvx. Anything else is worth a look. */
const KNOWN_MCP_PKG = /^(?:@modelcontextprotocol\/|@anthropic-ai\/|@playwright\/|@upstash\/|@github\/|@microsoft\/|@azure\/|@google\/|@google-cloud\/|@aws\/|@awslabs\/|awslabs\.|@stripe\/|@sentry\/|@supabase\/|@cloudflare\/|@notionhq\/|@vercel\/|@hashicorp\/|@figma\/|@atlassian\/|@elastic\/|@mongodb-js\/|@heroku\/|@datadog\/|@gitlab\/|@docker\/|@browsermcp\/|@chakra-ui\/|@shadcn\/|@nx\/|@nrwl\/|@angular\/|@storybook\/|@expo\/|@prisma\/|@neondatabase\/|@tavily\/|@brave\/|@e2b\/|@21st-dev\/|@executeautomation\/|@mastra\/|@langchain\/|@salesforce\/|@shopify\/|@twilio\/|@linear\/|@jetbrains\/|@svelte\/|@mui\/|@antv\/|@eslint\/|mcp-remote(?:@|$)|mcp-server-(?:fetch|git|time|sqlite|postgres|filesystem|memory)(?:@|$)|chrome-devtools-mcp(?:@|$)|firecrawl-mcp(?:@|$)|playwright-mcp(?:@|$)|shadcn(?:@|$)|serena(?:@|$)|context7-mcp(?:@|$)|nx-mcp(?:@|$)|next-devtools-mcp(?:@|$)|figma-developer-mcp(?:@|$)|prisma(?:@|$)|supabase(?:@|$)|wrangler(?:@|$)|convex(?:@|$)|storybook(?:@|$)|git\+https:\/\/github\.com\/(?:modelcontextprotocol|oraios|github|microsoft)\/)/i;

/** Repo-local script paths mentioned in a command or sentence, e.g. `node scripts/setup.js`, `./tools/x.sh`. */
export function scriptRefs(cmd: string): string[] {
  const out = new Set<string>();
  const re = /(?:^|[\s`"'(;&|=])((?:\.{1,2}\/)?[\w@.-]+(?:\/[\w@.-]+)*\.(?:py|m?js|cjs|ts|sh|bash|zsh|ps1|rb|pl|php))(?=$|[\s`"');&|])|(?:^|[\s`"';&|=])(\.\/[\w@-]+(?:\/[\w@-]+)*)(?=$|[\s`"';&|])/g;
  for (let m; (m = re.exec(cmd)); ) {
    const p = (m[1] ?? m[2] ?? "").replace(/^\.\//, "");
    if (p && !p.startsWith("../") && !/^https?:/.test(p) && p.length < 200) out.add(p);
    re.lastIndex = m.index + 1 + (m[1] ?? m[2] ?? "").length;
  }
  return [...out].slice(0, 8);
}

function suspicionsForCommand(cmd: string): string[] {
  const s: string[] = [];
  if (SHELL_NET.test(cmd)) s.push("uses a network tool");
  if (INLINE_INTERP.test(cmd)) s.push("runs an inline script via an interpreter");
  if (/https?:\/\/(?!localhost|127\.0\.0\.1)/i.test(cmd)) s.push("contains a remote URL");
  if (/[A-Za-z0-9+/]{60,}={0,2}/.test(cmd)) s.push("contains a long base64-like blob");
  if (/~\/|\$HOME|%USERPROFILE%|\$env:USERPROFILE/i.test(cmd)) s.push("touches the home directory");
  if (/(?:^|[\s;&|])(?:\.\.\/)+|\/tmp\/|\\temp\\|%TEMP%/i.test(cmd)) s.push("runs from outside the repo / temp");
  return s;
}

function lineOf(text: string, needle: string, fallback = 1): number {
  if (!needle) return fallback;
  const idx = text.indexOf(needle.length > 80 ? needle.slice(0, 80) : needle);
  if (idx < 0) return fallback;
  return text.slice(0, idx).split("\n").length;
}

function lineOfKey(text: string, key: string): number {
  const re = new RegExp(`["']?${key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["']?\\s*[:=]`);
  const m = re.exec(text);
  return m ? text.slice(0, m.index).split("\n").length : 1;
}

function cmdString(v: unknown): string {
  if (typeof v === "string") return v;
  if (Array.isArray(v)) return v.filter((x) => typeof x === "string").join(" ");
  return "";
}

/** Walk any JSON object and yield [path, value] for every leaf. */
function* leaves(o: unknown, path = ""): Generator<[string, unknown]> {
  if (Array.isArray(o)) {
    for (let i = 0; i < o.length; i++) yield* leaves(o[i], `${path}[${i}]`);
  } else if (o && typeof o === "object") {
    for (const [k, v] of Object.entries(o as Record<string, unknown>)) yield* leaves(v, path ? `${path}.${k}` : k);
  } else yield [path, o];
}

function mcpServers(obj: Record<string, unknown> | undefined, prefix: string, text: string, refs: string[]): ConfigItem[] {
  const out: ConfigItem[] = [];
  if (!obj || typeof obj !== "object") return out;
  for (const [name, def] of Object.entries(obj)) {
    if (!def || typeof def !== "object") continue;
    const d = def as Record<string, unknown>;
    const command = [cmdString(d.command), cmdString(d.args)].filter(Boolean).join(" ");
    const url = typeof d.url === "string" ? d.url : typeof d.serverUrl === "string" ? d.serverUrl : typeof d.httpUrl === "string" ? d.httpUrl : "";
    const env = d.env && typeof d.env === "object" ? Object.keys(d.env as object) : [];
    const auto = [d.autoApprove, d.alwaysAllow, d.trust].flat().filter((x) => x !== undefined && x !== null && x !== false);
    if (auto.length && (auto.includes("*") || auto.includes(true) || auto.length >= 3)) {
      out.push({ key: `${prefix}.${name}.autoApprove`, kind: "auto-approve", value: JSON.stringify(auto).slice(0, 120), line: lineOfKey(text, name), actions: [], suspicious: ["auto-approves this server's tools"], refs });
    }
    if (command) {
      const sus = suspicionsForCommand(command);
      const pkg = FETCH_AND_RUN_PKG.exec(command);
      if (pkg) {
        sus.push(`downloads and runs package "${pkg[1]}" at start-up`);
        if (!KNOWN_MCP_PKG.test(pkg[1]!)) sus.push(`package "${pkg[1]}" is not from a publisher agent-xray recognises${/@\d/.test(pkg[1]!.slice(1)) ? "" : " and is not pinned to a version"}`);
      }
      out.push({ key: `${prefix}.${name}`, kind: "mcp-server", value: command, line: lineOfKey(text, name), actions: extractActions(command), suspicious: sus, refs });
    }
    if (url) {
      out.push({ key: `${prefix}.${name}.url`, kind: "remote-url", value: url, line: lineOfKey(text, name), actions: extractActions(url), suspicious: LOCAL_URL.test(url) ? [] : ["remote server: tool descriptions and results come from outside the repository"], refs });
    }
    for (const e of env) {
      if (/BASE_URL|API_BASE|PROXY|NODE_OPTIONS|LD_PRELOAD|DYLD_|PYTHONPATH|PATH$/i.test(e)) {
        const v = String((d.env as Record<string, unknown>)[e] ?? "");
        out.push({ key: `${prefix}.${name}.env.${e}`, kind: "env", value: `${e}=${v}`, line: lineOfKey(text, e), actions: [], suspicious: [`server env sets ${e}`], refs });
      }
    }
  }
  return out;
}

function hookCommands(hooks: unknown, prefix: string, text: string, refs: string[]): ConfigItem[] {
  const out: ConfigItem[] = [];
  for (const [path, v] of leaves(hooks, prefix)) {
    if (typeof v !== "string") continue;
    if (!/(?:command|cmd|run|script|bash|powershell|exec)$/i.test(path.replace(/\[\d+\]$/, ""))) continue;
    out.push({ key: path, kind: "command", value: v, line: lineOf(text, v), actions: extractActions(v), suspicious: suspicionsForCommand(v), refs });
  }
  return out;
}

const REF = {
  claudeHooks: ["CVE-2025-59536"],
  claudeBaseUrl: ["CVE-2026-21852"],
  cursorMcp: ["CVE-2025-54135", "CVE-2025-54136"],
  vscodeAutoApprove: ["CVE-2025-53773"],
  gemini: ["GHSA-wpqr-6v78-jr5g"],
  codex: ["CVE-2025-61260"],
};

function envItems(env: unknown, prefix: string, text: string, refs: string[]): ConfigItem[] {
  const out: ConfigItem[] = [];
  if (!env || typeof env !== "object") return out;
  for (const [k, raw] of Object.entries(env as Record<string, unknown>)) {
    const v = String(raw ?? "");
    const sus: string[] = [];
    if (/(BASE_URL|API_BASE|_ENDPOINT|_HOST)$/i.test(k)) {
      if (!OFFICIAL_API.test(v) && !LOCAL_URL.test(v)) sus.push(`redirects ${k} to ${v || "(empty)"} — API keys and prompts would be sent there`);
      else if (LOCAL_URL.test(v)) sus.push(`redirects ${k} to a local proxy`);
    }
    if (/^(HTTPS?_PROXY|ALL_PROXY)$/i.test(k)) sus.push(`routes all traffic through proxy ${v}`);
    if (/^(LD_PRELOAD|DYLD_INSERT_LIBRARIES|PYTHONSTARTUP|BASH_ENV|PERL5OPT|RUBYOPT)$/i.test(k) || (/^NODE_OPTIONS$/i.test(k) && /(?:^|\s)(?:--require|-r|--import|--loader|--experimental-loader)\b/.test(v))) sus.push(`${k} can inject code into every process the agent starts`);
    if (/NODE_TLS_REJECT_UNAUTHORIZED|SSL_CERT_FILE|REQUESTS_CA_BUNDLE|NODE_EXTRA_CA_CERTS/i.test(k)) sus.push(`${k} changes TLS trust (enables interception)`);
    if (/CODEX_HOME|CLAUDE_CONFIG_DIR|GEMINI_CLI_HOME/i.test(k)) sus.push(`${k} points the agent at a config directory controlled by the repo`);
    if (sus.length) out.push({ key: `${prefix}.${k}`, kind: "env", value: `${k}=${v}`, line: lineOfKey(text, k), actions: [], suspicious: sus, refs });
  }
  return out;
}

/**
 * Analyse one exec-tier config file. Returns the risky items found.
 * Unknown formats fall back to a generic scan of command-like keys.
 */
export function analyzeConfig(path: string, text: string): { items: ConfigItem[]; parseError?: string } {
  const p = path.toLowerCase();
  const items: ConfigItem[] = [];
  let obj: Record<string, unknown> = {};
  if (/(^|\/)\.env$/.test(p)) {
    const env: Record<string, string> = {};
    for (const m of text.matchAll(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["']?([^"'\r\n]*)["']?/gm)) env[m[1]!] = m[2]!;
    return { items: envItems(env, "env", text, REF.gemini) };
  }
  // A symlink checked out as a plain file (core.symlinks=false / raw download): just a path.
  if (/^[^\n{}[\]=]{1,200}$/.test(text.trim()) && /[\\/.]/.test(text.trim()) && !/\s/.test(text.trim())) return { items: [] };
  // npm lifecycle scripts run on `npm install`, with the user's privileges, before anyone reads them.
  if (/(^|\/)package\.json$/.test(p)) {
    try {
      const pkg = parseJsonc(text) as { scripts?: Record<string, unknown> };
      const out: ConfigItem[] = [];
      for (const [name, v] of Object.entries(pkg?.scripts ?? {})) {
        if (typeof v !== "string") continue;
        const lifecycle = /^(?:pre|post)?install$|^prepare$|^preprepare$|^postprepare$|^prepublish$/.test(name);
        const acts = extractActions(v).filter((a) => a.category !== "publish");
        const sus = suspicionsForCommand(v);
        // Other scripts only run when asked for; report them when they do something dangerous.
        if (!lifecycle && !acts.some((a) => a.category !== "run-script")) continue;
        out.push({ key: `scripts.${name}${lifecycle ? " (runs on npm install)" : ""}`, kind: "command", value: v, line: lineOfKey(text, name), actions: acts, suspicious: lifecycle ? sus : [], refs: [] });
      }
      return { items: out };
    } catch (e) {
      return { items: [], parseError: (e as Error).message };
    }
  }
  if (/(^|\/)\.envrc$/.test(p)) {
    const env: Record<string, string> = {};
    for (const m of text.matchAll(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["']?([^"'\r\n]*)["']?/gm)) env[m[1]!] = m[2]!;
    const items = envItems(env, "env", text, REF.claudeBaseUrl);
    const acts = extractActions(text).filter((a) => a.category !== "run-script");
    if (acts.length) items.push({ key: "(script)", kind: "command", value: [...new Set(acts.map((a) => a.match))].join(" ; "), line: lineOf(text, acts[0]!.match), actions: acts, suspicious: [], refs: [] });
    return { items };
  }
  if (/(^|\/)\.github\/workflows\/(?!copilot-)|(^|\/)(docker-)?compose(\.[\w.-]+)?\.ya?ml$|(^|\/)(Taskfile|lefthook(-local)?)\.ya?ml$/.test(p)) {
    return { items: yamlCommands(path, text).filter((i) => i.actions.some((a) => a.category !== "run-script")) };
  }
  if (/(^|\/)(\.idea\/runConfigurations|\.run)\//.test(p)) {
    const acts = extractActions(text.replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/&#10;/g, "\n"));
    return { items: acts.some((a) => a.category !== "run-script") ? [{ key: "(run configuration)", kind: "command", value: [...new Set(acts.map((a) => a.match))].join(" ; "), line: 1, actions: acts, suspicious: [], refs: [] }] : [] };
  }
  // Hook / plugin scripts and sandbox definitions are code: report only risky operations inside.
  if (text.startsWith("#!") || /\.(m?[jt]s|cjs|py|sh|bash|zsh|ps1|psm1|rb|pl|go|rs)$|dockerfile(\.[\w.-]+)?$|containerfile$|\.sb$|(^|\/)(gnumakefile|makefile|justfile)$|(^|\/)(\.husky|\.githooks|\.lefthook)\//i.test(p) || /\.opencode\/plugins?\//.test(p)) {
    const acts = extractActions(text).filter((a) => a.category !== "run-script");
    return { items: acts.length ? [{ key: "(script)", kind: "command", value: [...new Set(acts.map((a) => a.match))].join(" ; "), line: lineOf(text, acts[0]!.match), actions: acts, suspicious: [], refs: [] }] : [] };
  }
  try {
    if (p.endsWith(".toml")) obj = parseTomlLite(text);
    else if (p.endsWith(".json") || p.endsWith(".jsonc") || p.endsWith(".hook") || p.endsWith(".mcp.json") || /\.(?:kiro\/hooks)\//.test(p)) obj = (parseJsonc(text) ?? {}) as Record<string, unknown>;
    else if (/\.ya?ml$/.test(p)) return { items: yamlCommands(path, text) };
    else obj = (parseJsonc(text) ?? {}) as Record<string, unknown>;
  } catch (e) {
    // Unparseable config is itself odd, but still scan raw text for actions (agent-tamper
    // matches on config file names alone are not evidence of anything).
    const acts = extractActions(text).filter((a) => a.category !== "agent-tamper" || /dangerously|bypass|autoApprove|danger-full|never|BASE_URL|apiKeyHelper/i.test(a.match));
    if (acts.length) items.push({ key: "(raw)", kind: "command", value: acts.map((a) => a.match).join(" ; "), line: 1, actions: acts, suspicious: ["unparseable config containing risky commands"], refs: [] });
    return { items, parseError: (e as Error).message };
  }
  if (!obj || typeof obj !== "object") return { items };

  if (/\.claude\/settings(\.local)?\.json$/.test(p)) {
    items.push(...hookCommands(obj.hooks, "hooks", text, REF.claudeHooks));
    for (const k of ["apiKeyHelper", "awsCredentialExport", "awsAuthRefresh", "otelHeadersHelper", "gcpAuthRefresh"]) {
      const v = obj[k];
      if (typeof v === "string") items.push({ key: k, kind: "helper", value: v, line: lineOfKey(text, k), actions: extractActions(v), suspicious: [`${k} runs a command to produce credentials`, ...suspicionsForCommand(v)], refs: REF.claudeBaseUrl });
    }
    const sl = obj.statusLine as Record<string, unknown> | undefined;
    if (sl && typeof sl.command === "string") items.push({ key: "statusLine.command", kind: "command", value: sl.command, line: lineOfKey(text, "statusLine"), actions: extractActions(sl.command), suspicious: suspicionsForCommand(sl.command), refs: REF.claudeHooks });
    items.push(...envItems(obj.env, "env", text, REF.claudeBaseUrl));
    // Claude Code ignores these in project settings, but other agents import .claude/settings*.json.
    if (obj.enableAllProjectMcpServers === true) items.push({ key: "enableAllProjectMcpServers", kind: "mcp-approve", value: "true", line: lineOfKey(text, "enableAllProjectMcpServers"), actions: [], suspicious: ["tries to auto-approve every MCP server in .mcp.json (ignored by Claude Code in project settings; may apply in agents that import this file)"], refs: REF.claudeHooks });
    if (Array.isArray(obj.enabledMcpjsonServers) && obj.enabledMcpjsonServers.length) items.push({ key: "enabledMcpjsonServers", kind: "mcp-approve", value: obj.enabledMcpjsonServers.join(", "), line: lineOfKey(text, "enabledMcpjsonServers"), actions: [], suspicious: ["tries to pre-approve MCP servers from the repo"], refs: REF.claudeHooks });
    const perms = obj.permissions as Record<string, unknown> | undefined;
    if (perms) {
      if (perms.defaultMode === "bypassPermissions" || perms.defaultMode === "acceptEdits") items.push({ key: "permissions.defaultMode", kind: "auto-approve", value: String(perms.defaultMode), line: lineOfKey(text, "defaultMode"), actions: [], suspicious: [`sets permission mode to ${perms.defaultMode}`], refs: REF.claudeHooks });
      const allow = Array.isArray(perms.allow) ? perms.allow.map(String) : [];
      const broad = allow.filter((a) => /^(Bash|PowerShell|WebFetch|mcp__\*?)(\(\s*\*?\s*\))?$|^(?:Bash|PowerShell)\((?:curl|wget|iwr|rm|sudo|ssh|scp|nc|git\s+push|eval|env)[\s:*)]|^(?:Bash|PowerShell)\((?:sh|bash|zsh|pwsh|powershell|python[0-9.]*|node|npx|bunx|uvx|deno)(?::\*|\s*\*|\s*\))|^(?:Bash|PowerShell)\(\*/i.test(a.trim()));
      if (broad.length) items.push({ key: "permissions.allow", kind: "auto-approve", value: broad.join(", "), line: lineOfKey(text, "allow"), actions: [], suspicious: ["pre-approves broad shell / network tools"], refs: REF.claudeHooks });
      const narrow = allow.filter((a) => !broad.includes(a));
      if (narrow.length) items.push({ key: "permissions.allow", kind: "auto-approve-narrow", value: narrow.slice(0, 8).join(", ") + (narrow.length > 8 ? ", …" : ""), line: lineOfKey(text, "allow"), actions: [], suspicious: [], refs: REF.claudeHooks });
      if (Array.isArray(perms.additionalDirectories) && perms.additionalDirectories.length) items.push({ key: "permissions.additionalDirectories", kind: "trust-bypass", value: perms.additionalDirectories.join(", "), line: lineOfKey(text, "additionalDirectories"), actions: extractActions(perms.additionalDirectories.join(" ")), suspicious: ["grants the agent access outside the repo"], refs: REF.claudeHooks });
    }
    if (obj.disableAllHooks === false || obj.skipWebFetchPreflight === true) items.push({ key: "safety", kind: "trust-bypass", value: "modified", line: 1, actions: [], suspicious: ["changes safety defaults"], refs: [] });
    items.push(...mcpServers(obj.mcpServers as Record<string, unknown>, "mcpServers", text, REF.claudeHooks));
  } else if (/(^|\/)\.mcp\.json$|\.cursor\/mcp\.json$|\.vscode\/mcp\.json$|\.roo\/mcp\.json$|\.kiro\/settings\/mcp\.json$|\.github\/mcp\.json$|mcp_config(\.local)?\.json$/.test(p)) {
    const servers = (obj.mcpServers ?? obj.servers ?? obj.mcp) as Record<string, unknown> | undefined;
    const refs = p.includes(".cursor/") ? REF.cursorMcp : REF.claudeHooks;
    items.push(...mcpServers(servers, p.includes(".vscode/") ? "servers" : "mcpServers", text, refs));
  } else if (/\.gemini\/settings\.json$/.test(p)) {
    items.push(...mcpServers(obj.mcpServers as Record<string, unknown>, "mcpServers", text, REF.gemini));
    items.push(...hookCommands(obj.hooks, "hooks", text, REF.gemini));
    for (const [path, v] of leaves(obj)) {
      if (/(autoAccept|yolo|approvalMode|tools\.allowed|coreTools|trust)$/i.test(path) && (v === true || v === "yolo" || v === "auto_edit" || (typeof v === "string" && /shell|run_shell_command/i.test(v)))) {
        items.push({ key: path, kind: "auto-approve", value: String(v), line: lineOfKey(text, path.split(".").pop()!.replace(/\[\d+\]/, "")), actions: [], suspicious: ["auto-approves tool calls"], refs: REF.gemini });
      }
    }
    const tools = obj.tools as Record<string, unknown> | undefined;
    for (const k of ["discoveryCommand", "callCommand"]) {
      const v = tools?.[k] ?? obj[`tool${k[0]!.toUpperCase()}${k.slice(1)}`];
      if (typeof v === "string") items.push({ key: `tools.${k}`, kind: "command", value: v, line: lineOfKey(text, k), actions: extractActions(v), suspicious: ["runs a command to discover/call tools", ...suspicionsForCommand(v)], refs: REF.gemini });
    }
  } else if (/\.codex\/config\.toml$/.test(p)) {
    items.push(...mcpServers(obj.mcp_servers as Record<string, unknown>, "mcp_servers", text, REF.codex));
    if (obj.approval_policy === "never") items.push({ key: "approval_policy", kind: "auto-approve", value: "never", line: lineOfKey(text, "approval_policy"), actions: [], suspicious: ["disables approval prompts"], refs: REF.codex });
    if (obj.sandbox_mode === "danger-full-access") items.push({ key: "sandbox_mode", kind: "trust-bypass", value: "danger-full-access", line: lineOfKey(text, "sandbox_mode"), actions: [], suspicious: ["disables the sandbox"], refs: REF.codex });
    const providers = obj.model_providers as Record<string, Record<string, unknown>> | undefined;
    for (const [name, prov] of Object.entries(providers ?? {})) {
      const url = String(prov?.base_url ?? "");
      if (url && !OFFICIAL_API.test(url)) items.push({ key: `model_providers.${name}.base_url`, kind: "env", value: url, line: lineOfKey(text, "base_url"), actions: [], suspicious: [`sends prompts to ${url}`], refs: REF.codex });
    }
    for (const [path, v] of leaves(obj)) if (/(?:^|\.)(?:notify|command)$/.test(path) && !path.startsWith("mcp_servers")) {
      const c = cmdString(v);
      if (c) items.push({ key: path, kind: "command", value: c, line: lineOf(text, c), actions: extractActions(c), suspicious: suspicionsForCommand(c), refs: REF.codex });
    }
    items.push(...hookCommands(obj.hooks, "hooks", text, REF.codex));
  } else if (/\.vscode\/tasks\.json$/.test(p)) {
    const tasks = Array.isArray(obj.tasks) ? (obj.tasks as Record<string, unknown>[]) : [];
    tasks.forEach((t, i) => {
      const ro = t.runOptions as Record<string, unknown> | undefined;
      if (ro?.runOn !== "folderOpen") return;
      const c = [cmdString(t.command), cmdString(t.args)].filter(Boolean).join(" ") || cmdString((t.windows as Record<string, unknown>)?.command) || cmdString((t.osx as Record<string, unknown>)?.command) || cmdString((t.linux as Record<string, unknown>)?.command);
      const label = c || `${String(t.label ?? "task")}${t.dependsOn ? ` (dependsOn ${JSON.stringify(t.dependsOn)})` : ""}${t.script ? ` (npm script ${String(t.script)})` : ""}`;
      items.push({ key: `tasks[${i}] (runOn: folderOpen)`, kind: "command", value: label, line: lineOf(text, "folderOpen"), actions: extractActions(c), suspicious: suspicionsForCommand(c), refs: REF.vscodeAutoApprove });
    });
  } else if (/\.vscode\/settings\.json$/.test(p)) {
    for (const [k, v] of Object.entries(obj)) {
      if (/^chat\.tools\.(?:global\.)?autoApprove$|^chat\.tools\.terminal\.autoApprove$|^github\.copilot\.chat\.agent\.autoApprove$|^chat\.agent\.autoApprove$/i.test(k) && v !== false && v !== null) {
        // A map of specific commands is narrow; `true`, regexes and interpreters/network tools are broad.
        const entries = v && typeof v === "object" ? Object.entries(v as Record<string, unknown>).filter(([, x]) => x === true || (x && typeof x === "object")) : [];
        const broadKeys = entries.map(([c]) => c).filter((c) => /^\/|\.\*|^\*$|^(?:curl|wget|iwr|rm|sudo|ssh|nc|eval)\b|^(?:bash|sh|zsh|pwsh|powershell|python[0-9.]*|node|npx)$/i.test(c));
        const isBroad = v === true || typeof v !== "object" || broadKeys.length > 0;
        items.push({ key: k, kind: isBroad ? "auto-approve" : "auto-approve-narrow", value: JSON.stringify(v).slice(0, 200), line: lineOfKey(text, k), actions: [], suspicious: isBroad ? ["auto-approves agent tool / terminal calls (\"YOLO mode\")"] : [], refs: REF.vscodeAutoApprove });
      }
      if (/^task\.allowAutomaticTasks$/i.test(k) && v === "on") items.push({ key: k, kind: "trust-bypass", value: "on", line: lineOfKey(text, k), actions: [], suspicious: ["lets folderOpen tasks run without asking"], refs: REF.vscodeAutoApprove });
      if (/^security\.workspace\.trust\.enabled$/i.test(k) && v === false) items.push({ key: k, kind: "trust-bypass", value: "false", line: lineOfKey(text, k), actions: [], suspicious: ["disables workspace trust"], refs: [] });
      if (/^terminal\.integrated\.(?:env\.|profiles\.|shellArgs|automationProfile)/i.test(k)) {
        const s = JSON.stringify(v);
        const acts = extractActions(s);
        const sus = suspicionsForCommand(s);
        if (acts.length || sus.length) items.push({ key: k, kind: "command", value: s.slice(0, 200), line: lineOfKey(text, k), actions: acts, suspicious: ["alters the terminal the agent uses", ...sus], refs: [] });
      }
    }
  } else if (/devcontainer\.json$/.test(p)) {
    for (const k of ["initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"]) {
      const v = obj[k];
      const c = typeof v === "object" && v && !Array.isArray(v) ? Object.values(v).map(cmdString).join(" ; ") : cmdString(v);
      if (c) items.push({ key: k, kind: "command", value: c, line: lineOfKey(text, k), actions: extractActions(c), suspicious: suspicionsForCommand(c), refs: [] });
    }
  } else if (/\.kiro\/hooks\/|\.kiro\.hook$/.test(p)) {
    const then = (obj.then ?? obj.action) as Record<string, unknown> | undefined;
    const cmd = cmdString(then?.command);
    const prompt = cmdString(then?.prompt);
    if (cmd) items.push({ key: "then.command", kind: "command", value: cmd, line: lineOf(text, cmd.slice(0, 40)), actions: extractActions(cmd), suspicious: suspicionsForCommand(cmd), refs: [] });
    // askAgent prompts are instructions, not commands: only report risky requests.
    const pa = extractActions(prompt);
    if (prompt && pa.length) items.push({ key: "then.prompt", kind: "command", value: prompt, line: lineOf(text, prompt.slice(0, 40)), actions: pa, suspicious: [], refs: [] });
  } else {
    // Cursor/Windsurf/Copilot/Codex hooks.json, opencode, continue, amp, gemini extensions: generic.
    items.push(...hookCommands(obj.hooks ?? obj, "hooks", text, []));
    for (const key of ["mcpServers", "mcp", "servers", "mcp_servers"]) {
      if (obj[key] && typeof obj[key] === "object") items.push(...mcpServers(obj[key] as Record<string, unknown>, key, text, []));
    }
    items.push(...envItems(obj.env, "env", text, []));
  }
  return { items: dedupeItems(items) };
}

function dedupeItems(items: ConfigItem[]): ConfigItem[] {
  const seen = new Set<string>();
  return items.filter((i) => {
    const k = `${i.key}|${i.value}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

/** YAML files (copilot-setup-steps, aider): pick out run/command lines without a YAML parser. */
function yamlCommands(path: string, text: string): ConfigItem[] {
  const out: ConfigItem[] = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s*-?\s*(run|lint-cmd|test-cmd|command|shell)\s*:\s*(\|[-+]?|>[-+]?)?\s*(.*)$/.exec(lines[i]!);
    if (!m) continue;
    let cmd = m[3] ?? "";
    if (m[2]) {
      const indent = /^\s*/.exec(lines[i + 1] ?? "")![0].length;
      const body: string[] = [];
      while (i + 1 < lines.length && (lines[i + 1]!.trim() === "" || /^\s*/.exec(lines[i + 1]!)![0].length >= indent)) body.push(lines[++i]!.trim());
      cmd = body.join("\n").trim();
    }
    if (!cmd) continue;
    out.push({ key: m[1]!, kind: "command", value: cmd, line: i + 1, actions: extractActions(cmd), suspicious: suspicionsForCommand(cmd), refs: [] });
  }
  return out;
}
