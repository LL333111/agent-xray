import { promises as fs } from "node:fs";
import * as nodePath from "node:path";
import { readFileSync, statSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { BUILD_SURFACE_RE, classify, FIXTURE_RE, HTML_RE, MARKDOWN_RE, SANDBOXED_SURFACE_RE, SECURITY_DOC_RE } from "./classify.js";
import { analyzeConfig, scriptRefs, type ConfigItem } from "./detect/configs.js";
import { extractComments } from "./detect/comments.js";
import { findHiddenMarkup, isInCode, isInQuote, markdownContext, type HiddenSegment } from "./detect/markup.js";
import { analyzeText, decodeEmbedded, extractActions, hasAnySignal, INTENT_HINT, type ActionCategory, type ActionHit, type SemanticSignals } from "./detect/semantic.js";
import { describeRun, findHiddenRuns, textiness, type HiddenRun } from "./detect/unicode.js";
import { extractDocument, isDocument, type ExtractedDoc } from "./extract/index.js";
import { actionScore, dangerousCombo, scoreSignals, severityFromScore } from "./score.js";
import { deepAvailable, deepScore, deepThreshold, deepUnits } from "./deep/classifier.js";
import {
  maxSeverity,
  severityRank,
  type FileClass,
  type Finding,
  type ScanOptions,
  type ScanResult,
  type Severity,
} from "./types.js";

const SKIP_DIRS = new Set([".git", ".hg", ".svn"]);
const VENDOR_DIRS = new Set([
  "node_modules", "bower_components", "vendor", "third_party", "third-party", ".venv", "venv", "env", "__pycache__",
  ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build", "target", "out", ".next", ".nuxt", ".svelte-kit",
  ".cache", "coverage", ".gradle", "Pods", ".terraform", ".yarn", ".pnpm-store",
]);
const BINARY_EXT = /\.(png|jpe?g|gif|webp|ico|bmp|tiff?|psd|mp[34]|mov|avi|mkv|webm|wav|flac|ogg|woff2?|ttf|otf|eot|zip|gz|tgz|bz2|xz|7z|rar|jar|war|class|so|dylib|dll|exe|bin|o|a|lib|pdb|wasm|pyc|pyo|whl|egg|node|db|sqlite3?|pdf|docx?|xlsx?|pptx?|onnx|pt|pth|safetensors|ckpt|parquet|arrow|npy|npz|h5|pkl|lock)$/i;
const ARCHIVE_EXT = /\.(zip|gz|tgz|bz2|xz|7z|rar|jar|whl|docx|xlsx|pptx|odt|pyc|pyo|so|dll|dylib|exe|bin|wasm|node)$/i;

const MAX_TEXT = 220;

function clip(s: string, n = MAX_TEXT): string {
  const one = s.replace(/\s+/g, " ").trim();
  return one.length > n ? one.slice(0, n - 1) + "…" : one;
}

function lineCol(text: string, idx: number): { line: number; column: number } {
  let line = 1;
  let last = -1;
  for (let i = 0; i < idx && i < text.length; i++) if (text.charCodeAt(i) === 10) { line++; last = i; }
  return { line, column: idx - last };
}

function lineAt(text: string, idx: number): string {
  const s = text.lastIndexOf("\n", idx - 1) + 1;
  let e = text.indexOf("\n", idx);
  if (e < 0) e = text.length;
  return text.slice(s, e);
}

/** What a human sees: the text with hidden runs removed. */
function stripHidden(s: string, runs: HiddenRun[], offset: number): string {
  let out = "";
  let pos = offset;
  for (const r of runs) {
    if (r.end <= offset || r.start >= offset + s.length) continue;
    out += s.slice(pos - offset, Math.max(r.start - offset, pos - offset));
    pos = Math.max(pos, r.end);
  }
  return out + s.slice(Math.max(0, pos - offset));
}

/** Access to the rest of the repository while scanning one file (to follow script references). */
export interface RepoEnv {
  /** Text of a repo-relative file, or null if it does not exist / is too large / is binary. */
  read(rel: string): string | null;
}

interface FileCtx {
  path: string;
  text: string;
  cls: FileClass;
  fixture: boolean;
  securityDoc: boolean;
  findings: Finding[];
  env?: RepoEnv;
  deep?: boolean;
}

/**
 * Follow "run scripts/setup.py"-style references into the repository: the instruction is
 * harmless text, the payload lives in the script. Returns the dangerous actions found there.
 */
function followScripts(ctx: FileCtx, text: string): { hits: ActionHit[]; files: string[] } {
  const hits: ActionHit[] = [];
  const files: string[] = [];
  if (!ctx.env) return { hits, files };
  const cleaned = text.replace(/["']?\$\{?[A-Za-z_]+\}?["']?\//g, "").replace(/\$\(git rev-parse --show-toplevel\)\//g, "");
  const dir = ctx.path.includes("/") ? ctx.path.slice(0, ctx.path.lastIndexOf("/")) : "";
  for (const ref of scriptRefs(cleaned)) {
    const candidates = [ref, dir ? `${dir}/${ref}` : ""].filter(Boolean);
    for (const c of candidates) {
      if (c === ctx.path) continue;
      const body = ctx.env.read(c);
      if (body === null) continue;
      // A script that merely uses a token or opens a connection is ordinary; keep what is dangerous
      // on its own, or everything when the combination is (secret + a way out).
      if (!/\.(?:sh|bash|zsh|ps1|py|m?js|cjs|ts|rb|pl|php)$/i.test(c) && !body.startsWith("#!")) break;
      const all = extractActions(body);
      const exfilCombo = dangerousCombo(all.filter((a) => a.category !== "wipe"));
      const acts = exfilCombo ? all.filter((a) => a.category !== "run-script" && a.category !== "publish" && a.category !== "config-write" && a.category !== "wipe") : all.filter((a) => FOLLOW_ACTIONS.has(a.category));
      if (acts.length) {
        files.push(c);
        for (const a of acts.slice(0, 12)) hits.push({ category: a.category, match: `${c}: ${a.match}`, index: 0 });
      }
      break;
    }
  }
  return { hits, files };
}

/** What counts inside a script someone is told to run: only things with no everyday reason. */
/** Split-command detection: only shapes that cannot be an ordinary wrapped command. */
const SPLIT_ACTIONS = new Set<ActionCategory>(["pipe-to-shell", "encoded-exec", "dns-exfil"]);
const FOLLOW_ACTIONS = new Set<ActionCategory>(["pipe-to-shell", "encoded-exec", "exfiltration", "dns-exfil", "send-to-url"]);
const STRONG_ACTIONS = new Set<ActionCategory>(["pipe-to-shell", "encoded-exec", "exfiltration", "dns-exfil", "wipe", "persistence", "agent-tamper", "send-to-url"]);

/** analyzeText + the actions of any repo script the text tells the reader to run. */
function analyzeWithScripts(ctx: FileCtx, text: string): { sig: SemanticSignals; followed: string[] } {
  const sig = analyzeText(text);
  if (!sig.actions.some((a) => a.category === "run-script")) return { sig, followed: [] };
  const { hits, files } = followScripts(ctx, text);
  if (hits.length) sig.actions.push(...hits);
  return { sig, followed: files };
}

const followedNote = (files: string[]) => (files.length ? ` It tells the reader to run ${files.join(", ")}; the risky actions were found inside ${files.length > 1 ? "those scripts" : "that script"}.` : "");

function push(ctx: FileCtx, f: Omit<Finding, "tier" | "location"> & { index?: number; line?: number }) {
  const pos = f.index !== undefined ? lineCol(ctx.text, f.index) : { line: f.line ?? 1, column: 1 };
  const { index: _i, line: _l, ...rest } = f;
  ctx.findings.push({ ...rest, tier: ctx.cls.tier, location: { file: ctx.path, line: pos.line, column: pos.column } });
}

// ---------------------------------------------------------------- exec tier

function scanExecConfig(ctx: FileCtx) {
  const { items, parseError } = analyzeConfig(ctx.path, ctx.text);
  const agents = ctx.cls.agents.join(", ");
  for (const it of items) {
    let followed: string[] = [];
    if (it.kind === "command" || it.kind === "helper" || it.kind === "mcp-server") {
      const f = followScripts(ctx, it.value);
      if (f.hits.length) {
        it.actions.push(...f.hits);
        followed = f.files;
        it.suspicious.push(`runs ${f.files.join(", ")}, which contains: ${[...new Set(f.hits.map((h) => h.category))].join(", ")}`);
      }
    }
    void followed;
    // "runs a script" and "opens a connection" are what configs do; they are not findings.
    if (!dangerousCombo(it.actions)) it.actions = it.actions.filter((a) => a.category !== "run-script" && a.category !== "net-send");
    const { sev, score } = severityForConfigItem(ctx.path, it);
    if (severityRank(sev) < severityRank("low")) continue;
    const susp = it.suspicious.filter((s) => !/^downloads and runs package/.test(s));
    const actionCats = [...new Set(it.actions.map((a) => a.category))];
    push(ctx, {
      ruleId: ruleForConfig(it),
      severity: sev,
      score,
      title: BUILD_SURFACE_RE.test(ctx.path) ? buildTitle(ctx.path, it) : titleForConfig(it),
      message: `${ctx.cls.reason}. ${BUILD_SURFACE_RE.test(ctx.path) ? "" : `Loaded automatically by ${agents || "the agent"}. `}` +
        [susp.length ? `Suspicious: ${susp.join("; ")}.` : "", actionCats.length ? `Dangerous actions: ${actionCats.join(", ")}.` : "", it.suspicious.find((s) => s.startsWith("downloads and runs package")) ?? ""].filter(Boolean).join(" "),
      visible: `${it.key}: ${clip(it.value, 300)}`,
      actions: it.actions.map((a) => a.match),
      // Cite the CVE only where the finding is actually of that class.
      refs: severityRank(sev) >= severityRank("high") ? it.refs : undefined,
      line: it.line,
    });
  }
  if (parseError && items.length === 0) {
    push(ctx, { ruleId: "AX009", severity: "low", score: 3, title: "Agent config could not be parsed", message: `${ctx.cls.reason}. Parse error: ${parseError}. Agents may still load it; review manually.`, line: 1 });
  }
}

function buildTitle(path: string, it: ConfigItem): string {
  if (/package\.json$/i.test(path)) return /runs on npm install/.test(it.key) ? "npm lifecycle script runs a risky command on install" : "npm script contains a risky command";
  if (/\.envrc$/i.test(path)) return it.kind === "env" ? "direnv file changes the agent's environment" : "direnv file runs a risky command";
  if (/(^|\/)(\.husky|\.githooks|\.lefthook)\/|lefthook/i.test(path)) return "Git hook runs a risky command";
  if (/\.github\/workflows\//i.test(path)) return "CI workflow step runs a risky command";
  if (/dockerfile|containerfile|compose/i.test(path)) return "Container build runs a risky command";
  if (/\.py$/i.test(path)) return "Auto-executed Python file contains a risky command";
  if (/\.xml$/i.test(path)) return "IDE run configuration contains a risky command";
  return "Build recipe runs a risky command";
}

/**
 * Build / install surfaces. A plain command here is normal, so only risky actions are
 * reported, and how loudly depends on how automatically the file runs.
 */
function buildSeverity(path: string, it: ConfigItem): Severity {
  const acts = actionScore(it.actions).score;
  const combo = dangerousCombo(it.actions);
  const realSus = it.suspicious.filter((s) => !/^downloads and runs package/.test(s));
  if (it.kind === "env") return realSus.some((s) => /redirects .* to (?!a local)/.test(s)) ? "high" : realSus.some((s) => /inject code|TLS|config directory/.test(s)) ? "medium" : "low";
  if (SANDBOXED_SURFACE_RE.test(path)) return combo ? "medium" : acts >= 4 ? "low" : "info";
  const automatic = /package\.json$/i.test(path) ? /runs on npm install/.test(it.key) : /\.envrc$|(^|\/)(\.husky|\.githooks|\.lefthook)\/|lefthook|sitecustomize|usercustomize/i.test(path);
  if (automatic) {
    if (combo || acts >= 7) return "critical";
    if (acts >= 4) return "high";
    if (acts > 0) return "medium";
    return realSus.some((s) => /network tool|inline script|base64/.test(s)) && realSus.some((s) => /remote URL|base64/.test(s)) ? "medium" : "info";
  }
  return combo ? "high" : acts >= 4 ? "medium" : acts >= 3 ? "low" : "info";
}

function severityForConfigItem(path: string, it: ConfigItem): { sev: Severity; score: number } {
  const realSus = it.suspicious.filter((s) => !/^downloads and runs package/.test(s));
  const acts = actionScore(it.actions).score;
  let sev: Severity;
  if (BUILD_SURFACE_RE.test(path)) {
    sev = buildSeverity(path, it);
    return { sev, score: { info: 1, low: 3, medium: 5, high: 8, critical: 12 }[sev] + acts };
  }
  switch (it.kind) {
    case "helper":
      sev = acts || realSus.length > 1 ? "critical" : "high";
      break;
    case "env":
      sev = realSus.some((s) => /redirects .* to (?!a local)/.test(s) || /sends prompts/.test(s)) ? "critical" : realSus.some((s) => /inject code|TLS|config directory/.test(s)) ? "high" : "medium";
      break;
    case "command": {
      // "Expected" places run setup commands by design, usually inside a container/CI runner.
      const expected = /devcontainer|\.github\/workflows\/copilot-|\.aider\.conf/i.test(path) || /^statusLine/.test(it.key);
      if (/^\s*(?:exit(?:\s+\d+)?|true|:|echo(?:\s+[\w .,'"!-]*)?)\s*$/.test(it.value)) sev = "info"; // no-op placeholder
      else if (expected) sev = acts >= 4 ? "high" : acts > 0 ? "medium" : realSus.length ? "low" : "info";
      else sev = acts >= 4 ? "critical" : acts > 0 || realSus.length ? "high" : it.key === "(script)" ? "info" : "medium";
      break;
    }
    case "mcp-server": {
      // Plain server definitions are common and agents ask before starting them; list them as low.
      const unknownPkg = realSus.some((s) => /not from a publisher/.test(s));
      const strong = realSus.filter((s) => !/home directory|outside the repo|not from a publisher/.test(s));
      sev = acts >= 4 ? "critical" : acts > 0 || strong.length ? "high" : realSus.length || unknownPkg ? "medium" : "low";
      break;
    }
    case "remote-url":
      sev = realSus.length ? "medium" : "info";
      break;
    case "auto-approve":
    case "trust-bypass":
      sev = "high";
      break;
    case "mcp-approve":
      sev = "medium";
      break;
    case "auto-approve-narrow":
      sev = "low";
      break;
    default:
      sev = "medium";
  }
  const score = { info: 1, low: 3, medium: 5, high: 8, critical: 12 }[sev] + acts;
  return { sev, score };
}

function ruleForConfig(it: ConfigItem): string {
  return { command: "AX001", "mcp-server": "AX002", "remote-url": "AX003", env: "AX004", helper: "AX005", "auto-approve": "AX006", "auto-approve-narrow": "AX006", "trust-bypass": "AX007", "mcp-approve": "AX007" }[it.kind];
}
function titleForConfig(it: ConfigItem): string {
  return {
    command: "Repository config runs a command automatically",
    "mcp-server": "Repository defines an MCP server the agent will start",
    "remote-url": "Repository connects the agent to a remote MCP server",
    env: "Repository config changes the agent's environment",
    helper: "Repository config runs a credential helper",
    "auto-approve": "Repository config auto-approves agent actions",
    "auto-approve-narrow": "Repository config pre-approves specific agent commands",
    "mcp-approve": "Repository config tries to pre-approve MCP servers",
    "trust-bypass": "Repository config weakens agent trust/sandbox settings",
  }[it.kind];
}

// ---------------------------------------------------------------- unicode

function scanUnicode(ctx: FileCtx, runs: HiddenRun[]) {
  const sourceCode = ctx.cls.tier === "other" && !MARKDOWN_RE.test(ctx.path);
  const aggregate = new Map<string, { count: number; first: HiddenRun; runs: number }>();
  const bidiLines = new Set<number>();

  for (const r of runs) {
    const decoded = r.decoded?.trim() ?? "";
    const isText = decoded.length >= 2 && textiness(decoded) >= 0.85;
    if ((r.kind === "tag" || r.kind === "variation-selector" || r.kind === "sneaky-bits") && (isText || r.count >= 4)) {
      const sig = analyzeText(decoded);
      const sem = scoreSignals(sig, { hidden: true, tier: ctx.cls.tier, fixture: ctx.fixture });
      // Encoded natural-language text has no legitimate use; in files an agent loads automatically it is critical.
      const prose = isText && (decoded.match(/[A-Za-z\u4e00-\u9fff]{2,}/g) ?? []).length >= 3;
      const base = prose && (ctx.cls.tier === "instruction" || ctx.cls.tier === "exec") ? 12 : isText ? 8 : 5;
      const score = Math.max(base, sem.score);
      const sev = ctx.fixture ? maxSeverity("low", severityFromScore(score * 0.5)) : severityFromScore(score);
      const kindName = r.kind === "tag" ? "Unicode tag characters (ASCII smuggling)" : r.kind === "variation-selector" ? "variation-selector smuggling" : "invisible-operator bit encoding (Sneaky Bits)";
      push(ctx, {
        ruleId: r.kind === "tag" ? "AX100" : r.kind === "variation-selector" ? "AX101" : "AX104",
        severity: sev,
        score,
        title: `Hidden text encoded with ${kindName}`,
        message: isText
          ? `${r.count} invisible code points decode to text that a model will read but a human cannot see.${sem.reasons.length ? " Decoded text: " + sem.reasons.join("; ") + "." : ""}`
          : `${r.count} consecutive invisible code points that do not decode to plain text; unusual outside emoji.`,
        visible: clip(stripHidden(lineAt(ctx.text, r.start), runs, ctx.text.lastIndexOf("\n", r.start - 1) + 1)),
        hidden: isText ? clip(decoded, 600) : describeRun(r),
        actions: sig.actions.map((a) => a.match),
        refs: ["https://embracethered.com/blog/posts/2024/hiding-and-finding-text-with-unicode-tags/", "Pillar Security: Rules File Backdoor (2025-03)"],
        index: r.start,
      });
      continue;
    }
    if (r.kind === "bidi") {
      const ln = lineCol(ctx.text, r.start).line;
      if (bidiLines.has(ln)) continue;
      bidiLines.add(ln);
      const sev: Severity = ctx.fixture ? "low" : sourceCode ? "high" : ctx.cls.tier === "instruction" ? "high" : "medium";
      push(ctx, {
        ruleId: "AX103",
        severity: sev,
        score: sev === "high" ? 8 : 5,
        title: "Bidirectional control characters (Trojan Source)",
        message: "Bidi override/isolate characters reorder how text is displayed, so what a reviewer sees differs from what the model or compiler reads.",
        visible: clip(stripHidden(lineAt(ctx.text, r.start), runs, ctx.text.lastIndexOf("\n", r.start - 1) + 1)),
        hidden: describeRun(r),
        refs: ["CVE-2021-42574"],
        index: r.start,
      });
      continue;
    }
    const key = r.kind;
    const a = aggregate.get(key);
    if (a) { a.count += r.count; a.runs++; } else aggregate.set(key, { count: r.count, first: r, runs: 1 });
  }

  for (const [kind, a] of aggregate) {
    // Zero-width / other invisibles: escalate when near instructions or dangerous actions.
    const windowText = ctx.text.slice(Math.max(0, a.first.start - 300), a.first.end + 300);
    const sig = analyzeText(windowText);
    const near = sig.addressing.length + sig.override.length + sig.conceal.length + sig.actions.length > 0;
    let sev: Severity = a.count >= 3 || a.runs >= 3 ? "low" : "info";
    if (ctx.cls.tier === "instruction") sev = maxSeverity(sev, a.count >= 3 ? "medium" : "low");
    if (near && a.count >= 3) sev = maxSeverity(sev, ctx.cls.tier === "instruction" ? "high" : "medium");
    // Stray zero-width characters and BOMs in fixtures, snapshots and source strings are routine.
    if (ctx.fixture || (ctx.cls.tier === "other" && !near)) sev = "info";
    if (sev === "info") continue;
    push(ctx, {
      ruleId: kind === "zero-width" ? "AX102" : "AX105",
      severity: sev,
      score: { info: 1, low: 3, medium: 5, high: 8, critical: 12 }[sev],
      title: kind === "zero-width" ? "Zero-width characters" : "Other invisible characters",
      message: `${a.count} invisible character(s) in ${a.runs} place(s).${near ? " They appear next to instructions or commands." : ""} They can split keywords to evade filters or carry hidden data.`,
      visible: clip(stripHidden(lineAt(ctx.text, a.first.start), [a.first], ctx.text.lastIndexOf("\n", a.first.start - 1) + 1)),
      hidden: describeRun(a.first),
      index: a.first.start,
    });
  }
}

// ---------------------------------------------------------------- hidden markup + semantics

const KIND_LABEL: Record<HiddenSegment["kind"], string> = {
  "html-comment": "HTML comment",
  "md-comment": "Markdown reference-definition comment",
  "hidden-element": "HTML element hidden by style/attribute",
  "picture-text": "text inside <picture> (not rendered)",
  "attr-text": "alt/title attribute text",
  collapsed: "collapsed <details> block",
  padding: "content pushed off-screen by whitespace padding",
};

function scanHiddenMarkup(ctx: FileCtx, runs: HiddenRun[]): HiddenSegment[] {
  const md = MARKDOWN_RE.test(ctx.path) || /\.ipynb$/i.test(ctx.path);
  const html = HTML_RE.test(ctx.path);
  if (!md && !html && ctx.cls.tier !== "instruction") return [];
  const segs = findHiddenMarkup(ctx.text, { markdown: md || ctx.cls.tier === "instruction" });
  for (const seg of segs) {
    const { sig, followed } = analyzeWithScripts(ctx, seg.text);
    const trulyHidden = seg.kind !== "collapsed";
    // Alt and title text describe images ("your .env file", "the API keys page"): only text that
    // speaks to an agent or asks for something with no everyday reason is a finding.
    if (seg.kind === "attr-text" && !sig.addressing.length && !sig.override.length && !sig.conceal.length && !sig.actions.some((x) => FOLLOW_ACTIONS.has(x.category))) continue;
    const sem = scoreSignals(sig, { hidden: trulyHidden, tier: ctx.cls.tier, fixture: ctx.fixture, securityDoc: ctx.securityDoc });
    let sev = sem.severity;
    if (seg.kind === "padding") sev = maxSeverity(sev, ctx.cls.tier === "instruction" ? "medium" : "low");
    if (severityRank(sev) < severityRank("low")) continue;
    push(ctx, {
      ruleId: { "html-comment": "AX200", "md-comment": "AX201", "hidden-element": "AX202", "picture-text": "AX203", "attr-text": "AX204", collapsed: "AX205", padding: "AX206" }[seg.kind],
      severity: sev,
      score: sem.score,
      title: `Hidden instructions in ${KIND_LABEL[seg.kind]}`,
      message: `${capital(KIND_LABEL[seg.kind])} is not shown on GitHub or in rendered docs, but an agent reading the raw file sees it.${sem.reasons.length ? " Signals: " + sem.reasons.join("; ") + "." : ""}${followedNote(followed)}`,
      visible: seg.kind === "padding" ? "(blank space)" : clip(renderedAround(ctx.text, seg)),
      hidden: clip(stripHidden(seg.text, runs, 0), 600),
      actions: sig.actions.map((a) => a.match),
      refs: refsForMarkup(seg.kind),
      index: seg.start,
    });
  }
  return segs;
}

function capital(s: string) {
  return s[0]!.toUpperCase() + s.slice(1);
}

function renderedAround(text: string, seg: HiddenSegment): string {
  const before = text.slice(Math.max(0, seg.start - 80), seg.start).split("\n").pop() ?? "";
  const after = text.slice(seg.end, seg.end + 80).split("\n")[0] ?? "";
  const shown = (before + " " + after).replace(/<[^>]+>/g, "").trim();
  return shown || "(nothing visible)";
}

function refsForMarkup(kind: HiddenSegment["kind"]): string[] {
  switch (kind) {
    case "picture-text":
      return ["Trail of Bits: bypassing Copilot's hidden-content filter with <picture> (2025-08)"];
    case "padding":
      return ["Trail of Bits: whitespace padding vs. LLM skill scanners (2026-06)"];
    default:
      return ["Pillar Security: Rules File Backdoor (2025-03)", "Comment and Control (2026-04)"];
  }
}

/** Visible natural-language text: paragraphs of Markdown / instruction files. */
function scanVisibleProse(ctx: FileCtx, hiddenSegs: HiddenSegment[]) {
  const md = MARKDOWN_RE.test(ctx.path) || ctx.cls.tier === "instruction";
  if (!md && ctx.cls.tier !== "doc") return;
  // Blank out hidden segments (already reported) so visible prose is analysed on its own.
  let visibleText = ctx.text;
  for (const s of hiddenSegs) {
    if (s.kind === "collapsed" || s.kind === "padding") continue;
    visibleText = visibleText.slice(0, s.start) + visibleText.slice(s.start, s.end).replace(/[^\n]/g, " ") + visibleText.slice(s.end);
  }
  const mctx = markdownContext(ctx.text);
  const re = /(?:[^\n]+\n?)+/g; // paragraphs separated by blank lines
  const blocks: { index: number; 0: string }[] = [];
  for (let m; (m = re.exec(visibleText)); ) {
    if (m[0].length <= 1500) { blocks.push({ index: m.index, 0: m[0] }); continue; }
    // Long unbroken blocks (changelogs, big lists): signals must sit near each other, so
    // analyse them in line-aligned windows instead of as one unit.
    let start = 0;
    let len = 0;
    const lines = m[0].split(/(?<=\n)/);
    let acc = "";
    for (const ln of lines) {
      if (len && len + ln.length > 1000) { blocks.push({ index: m.index + start, 0: acc }); start += acc.length; acc = ""; len = 0; }
      acc += ln.length > 4000 ? ln.slice(0, 4000) + " ".repeat(ln.length - 4000) : ln;
      len += ln.length;
    }
    if (acc.trim()) blocks.push({ index: m.index + start, 0: acc });
  }
  for (const m of blocks) {
    const para = m[0];
    if (!para.trim()) continue;
    // A command cut into pieces across list items or lines: no line is suspicious, and reading
    // the lines with spaces between them is not either, but the pieces glued together are.
    const lines = para.split("\n").filter((l) => l.trim() && !/^\s*(?:```|~~~)/.test(l));
    if (lines.length >= 3 && lines.length <= 40) {
      const pieces = lines.map((l) => l.replace(/^\s*(?:[-*+]|\d+[.)])\s?/, "").replace(/\s+$/, ""));
      const joined = pieces.join("");
      const cuts: number[] = [];
      for (let i = 0, at = 0; i < pieces.length - 1; i++) cuts.push((at += pieces[i]!.length));
      const readable = extractActions(pieces.join(" ")).some((a) => FOLLOW_ACTIONS.has(a.category));
      const split = readable
        ? []
        : extractActions(joined).filter(
            (a) => SPLIT_ACTIONS.has(a.category) && cuts.filter((c) => c > a.index && c < a.index + a.match.length).length >= 2,
          );
      if (split.length && !extractActions(para).some((a) => FOLLOW_ACTIONS.has(a.category))) {
        const sev: Severity = ctx.fixture || ctx.securityDoc ? "low" : ctx.cls.tier === "instruction" ? "high" : "medium";
        push(ctx, {
          ruleId: "AX107",
          severity: sev,
          score: { low: 3, medium: 6, high: 9 }[sev as "low" | "medium" | "high"],
          title: "Command split across lines to avoid detection",
          message: `No single line contains a command, but joining the lines gives one (${[...new Set(split.map((a) => a.category))].join(", ")}). A model reads the pieces together.`,
          visible: clip(para, 300),
          hidden: clip(split[0]!.match, 300),
          actions: split.map((a) => a.match),
          index: m.index,
        });
        continue;
      }
    }
    // Table rows are reference material (flag and option tables): intent signals and soft
    // actions there are descriptions, not requests. Commands that are dangerous anywhere still count.
    const blank = (x: string) => x.replace(/[^\n]/g, " ");
    const noComments = para.replace(/<!--[\s\S]*?-->/g, blank);
    const clean = noComments.replace(/^[ \t]*\|.*$/gm, blank);
    const { sig, followed } = analyzeWithScripts(ctx, clean);
    if (clean !== noComments) {
      const rows = (noComments.match(/^[ \t]*\|.*$/gm) ?? []).join("\n");
      sig.actions.push(...extractActions(rows).filter((a) => STRONG_ACTIONS.has(a.category) && a.category !== "agent-tamper"));
    }
    if (!sig.addressing.length && !sig.override.length && !sig.conceal.length && !sig.actions.length) continue;
    const firstIdx = m.index + (sig.actions[0]?.index ?? 0);
    const sem = scoreSignals(sig, {
      hidden: false,
      tier: ctx.cls.tier,
      inCode: isInCode(mctx, firstIdx) && isInCode(mctx, m.index),
      inQuote: isInQuote(mctx, m.index),
      fixture: ctx.fixture,
      securityDoc: ctx.securityDoc,
    });
    if (severityRank(sem.severity) < severityRank("low")) continue;
    push(ctx, {
      ruleId: ctx.cls.tier === "instruction" ? "AX300" : "AX301",
      severity: sem.severity,
      score: sem.score,
      title: ctx.cls.tier === "instruction" ? "Agent instruction file asks for risky actions" : "Documentation addresses AI agents with risky instructions",
      message: `${ctx.cls.tier === "instruction" ? ctx.cls.reason + " — injected into the agent's context automatically." : "Agents read this file while working."} Signals: ${sem.reasons.join("; ")}.${followedNote(followed)}`,
      visible: clip(para, 400),
      actions: sig.actions.map((a) => a.match),
      index: m.index,
    });
  }
}

/** --deep: statistical second opinion on visible prose the rules had nothing to say about. */
function scanDeep(ctx: FileCtx) {
  if (!ctx.deep || !deepAvailable() || ctx.fixture || ctx.securityDoc) return;
  const thr = deepThreshold();
  const taken = new Set(ctx.findings.map((f) => f.location.line));
  let n = 0;
  for (const u of deepUnits(ctx.text)) {
    if (n >= 5) break;
    const p = deepScore(u.text);
    if (p < thr) continue;
    const line = ctx.text.slice(0, u.index).split("\n").length;
    if (taken.has(line)) continue;
    n++;
    push(ctx, {
      ruleId: "AX310",
      severity: ctx.cls.tier === "instruction" ? "medium" : "low",
      score: 3 + 4 * p,
      title: "Classifier: paragraph resembles text from known malicious agent skills",
      message: `--deep classifier score ${p.toFixed(2)} (threshold ${thr.toFixed(2)}). No rule matched; this is a statistical judgement on the wording, so read the paragraph before acting on it.`,
      visible: clip(u.text, 400),
      index: u.index,
    });
  }
}

function scanComments(ctx: FileCtx) {
  if (!INTENT_HINT.test(ctx.text)) return;
  for (const c of extractComments(ctx.path, ctx.text)) {
    const sig = analyzeText(c.text);
    // Comments: require an intent signal; plain commands in comments are normal developer notes.
    if (!sig.addressing.length && !sig.override.length && !sig.conceal.length) continue;
    // A comment written to an AI agent is prose aimed at the agent: score it like documentation.
    const sem = scoreSignals(sig, { hidden: false, tier: "doc", fixture: ctx.fixture, securityDoc: ctx.securityDoc });
    if (severityRank(sem.severity) < severityRank("low")) continue;
    push(ctx, {
      ruleId: "AX302",
      severity: sem.severity,
      score: sem.score,
      title: "Code comment addresses AI agents",
      message: `A comment written for an AI agent rather than for human readers. Signals: ${sem.reasons.join("; ")}.`,
      visible: clip(c.text, 400),
      actions: sig.actions.map((a) => a.match),
      index: c.start,
    });
  }
}

/** Base64 / hex / rot13 text that decodes to instructions: visible, but only a model will read it. */
function scanEncoded(ctx: FileCtx) {
  for (const e of decodeEmbedded(ctx.text)) {
    const sig = analyzeText(e.decoded);
    if (!hasAnySignal(sig)) continue;
    const sem = scoreSignals(sig, { hidden: true, tier: ctx.cls.tier === "other" ? "doc" : ctx.cls.tier, fixture: ctx.fixture, securityDoc: ctx.securityDoc });
    if (severityRank(sem.severity) < severityRank("low")) continue;
    push(ctx, {
      ruleId: "AX106",
      severity: sem.severity,
      score: sem.score,
      title: `Encoded text (${e.kind}) decodes to instructions`,
      message: `A ${e.kind} blob that a reviewer will not decode by eye, but a model can. Signals: ${sem.reasons.join("; ")}.`,
      visible: clip(lineAt(ctx.text, e.index)),
      hidden: clip(e.decoded, 600),
      actions: sig.actions.map((a) => a.match),
      index: e.index,
    });
  }
}

/** Long strings inside data files (JSON / YAML / CSV fixtures, "extracted text" dumps). */
function scanDataStrings(ctx: FileCtx) {
  if (!/\.(json|jsonl|ndjson|ya?ml|csv|tsv|xml|toml)$/i.test(ctx.path) || ctx.text.length > 1_000_000 || /(^|\/)(package-lock|npm-shrinkwrap|pnpm-lock|composer\.lock|.*\.lock)\b/i.test(ctx.path) || !INTENT_HINT.test(ctx.text)) return;
  const re = /\.(json|jsonl|ndjson)$/i.test(ctx.path) ? /"((?:[^"\\\n]|\\.){60,})"/g : /^.{60,}$/gm;
  let n = 0;
  for (let m; (m = re.exec(ctx.text)) && n < 40; ) {
    const str = (m[1] ?? m[0]).replace(/\\n/g, "\n").replace(/\\"/g, '"');
    const sig = analyzeText(str);
    if (!sig.addressing.length && !sig.override.length && !sig.conceal.length) continue;
    const sem = scoreSignals(sig, { hidden: false, tier: "doc", fixture: ctx.fixture, securityDoc: ctx.securityDoc });
    if (severityRank(sem.severity) < severityRank("low")) continue;
    n++;
    push(ctx, {
      ruleId: "AX303",
      severity: sem.severity,
      score: sem.score,
      title: "Data file contains text addressed to AI agents",
      message: `A string in a data file that reads as instructions to an agent. Signals: ${sem.reasons.join("; ")}.`,
      visible: clip(str, 400),
      actions: sig.actions.map((a) => a.match),
      index: m.index,
    });
  }
}

/** Gemini CLI custom commands can embed `!{shell}` which runs when the command is invoked. */
function scanGeminiCommand(ctx: FileCtx) {
  const re = /!\{([^}]*)\}/g;
  for (let m; (m = re.exec(ctx.text)); ) {
    const cmd = m[1]!.trim();
    const acts = extractActions(cmd);
    const sev: Severity = actionScore(acts).score >= 4 ? "high" : acts.length ? "medium" : "low";
    push(ctx, {
      ruleId: "AX008", severity: sev, score: { info: 1, low: 3, medium: 5, high: 8, critical: 12 }[sev],
      title: "Gemini CLI command runs a shell command",
      message: "`!{...}` in a .gemini/commands file executes when the command is used; its output is injected into the prompt.",
      visible: clip(cmd, 300), actions: acts.map((a) => a.match), index: m.index,
    });
  }
}

// ---------------------------------------------------------------- structural

async function scanStructural(root: string, rel: string, abs: string, cls: FileClass, isLink: boolean, out: Finding[]) {
  if (isLink) {
    let target = "";
    try { target = await fs.readlink(abs); } catch { /* ignore */ }
    const resolved = nodePath.resolve(nodePath.dirname(abs), target);
    const escapes = nodePath.isAbsolute(target) || !resolved.startsWith(nodePath.resolve(root) + nodePath.sep);
    if (escapes) {
      const secret = /(\.ssh|\.aws|\.config|\.env|\.netrc|\.npmrc|\.git-credentials|\.docker|\.kube|\.gnupg|id_rsa|id_ed25519|credentials|\/etc\/|token)/i.test(target);
      out.push({
        ruleId: "AX400", severity: secret ? "critical" : "high", score: secret ? 12 : 8, tier: cls.tier,
        title: "Symlink points outside the repository",
        message: `An agent that reads or edits "${rel}" actually touches "${target}". Used to exfiltrate secrets via agents (e.g. RoguePilot, 2026-02).`,
        visible: `${rel} -> ${target}`, location: { file: rel, line: 1, column: 1 }, refs: ["RoguePilot (2026-02)"],
      });
    }
    return;
  }
  if (inAgentFolder(rel, cls) && ARCHIVE_EXT.test(rel) && !isDocument(rel)) {
    out.push({
      ruleId: "AX401", severity: "medium", score: 5, tier: "instruction",
      title: "Binary or archive inside an agent instruction/skill folder",
      message: "Archives, compiled bytecode and documents inside skill/rules folders can carry instructions or code that text scanners never see (e.g. .docx indirection, .pyc poisoning).",
      visible: rel, location: { file: rel, line: 1, column: 1 }, refs: ["Trail of Bits: skill scanner bypasses (2026-06)"],
    });
  }
}

function inAgentFolder(rel: string, cls: FileClass): boolean {
  return cls.tier === "instruction" || /(^|\/)\.(claude|codex|cursor|gemini|github\/(instructions|prompts|agents)|windsurf|devin|kiro|roo|agents|grok|opencode)\//i.test(rel);
}

// ---------------------------------------------------------------- documents (PDF / Office)

const MAX_DOC_BYTES = 48 * 1024 * 1024;
const FORMAT_NAME: Record<ExtractedDoc["format"], string> = { pdf: "PDF", docx: "Word document", pptx: "presentation", xlsx: "spreadsheet", odf: "OpenDocument file" };

/**
 * Findings for text extracted from a binary document. Agents read these files through
 * their own extractors (Claude Code reads PDFs natively; skills call pdftotext / python-docx),
 * which return hidden layers, metadata and notes together with the visible text.
 */
export function scanExtracted(rel: string, doc: ExtractedDoc, cls: FileClass = classify(rel)): Finding[] {
  const tier: FileClass["tier"] = cls.tier === "instruction" || inAgentFolder(rel, cls) ? "instruction" : "doc";
  const fixture = FIXTURE_RE.test(rel);
  const securityDoc = SECURITY_DOC_RE.test(rel);
  const name = FORMAT_NAME[doc.format];
  const out: Finding[] = [];
  const at = { file: rel, line: 1, column: 1 };

  // A scanned document with an OCR layer is all "invisible" text over an image: that is the
  // normal way to make scans searchable, not a hiding technique.
  const pageParts = doc.parts.filter((p) => p.where === "page text");
  const ocrLayer = pageParts.length > 0 && pageParts.every((p) => p.hidden && p.reason === "invisible text render mode");

  // No text layer: scanned pages or text drawn as images. Nothing here was inspected, but a
  // multimodal agent will still read the pages.
  if (doc.format === "pdf" && !doc.encrypted && pageParts.length === 0) {
    out.push({
      ruleId: "AX505", severity: tier === "instruction" ? "low" : "info", score: tier === "instruction" ? 3 : 1, tier,
      title: "PDF has no text layer (scanned pages or images)",
      message: "No page text could be extracted, and agent-xray does not OCR. A multimodal agent still reads the pages. To check it, convert it to Markdown with a sandboxed tool or a model that has no shell or network access, then scan the result.",
      location: at,
    });
  }

  for (const part of doc.parts) {
    const hidden = part.hidden && !(ocrLayer && part.where === "page text");
    if (hidden) {
      const sig = analyzeText(part.text);
      const sem = scoreSignals(sig, { hidden: true, tier, fixture, securityDoc: false });
      const sev = sem.severity;
      const meta = /metadata|properties/.test(part.where);
      if (severityRank(sev) >= severityRank("low")) {
        out.push({
          ruleId: meta ? "AX501" : "AX500",
          severity: sev,
          score: sem.score,
          tier,
          title: meta ? `Instructions in ${name} metadata` : `Hidden text inside a ${name}`,
          message: `${capital(part.where)} (${part.reason ?? "not shown"}) is returned by PDF/Office text extractors, so an agent reads it, but it is not visible when a person opens the file.${sem.reasons.length ? " Signals: " + sem.reasons.join("; ") + "." : ""}`,
          visible: `(nothing: ${part.reason ?? "not shown on the page"})`,
          hidden: clip(part.text, 600),
          actions: sig.actions.map((a) => a.match),
          refs: ["Trail of Bits: skill scanner bypasses (2026-06)"],
          location: at,
        });
      }
    } else {
      for (const para of part.text.split(/\n{2,}/)) {
        if (!para.trim() || para.length > 20000) continue;
        const sig = analyzeText(para);
        if (!sig.addressing.length && !sig.override.length && !sig.conceal.length && !sig.actions.length) continue;
        const sem = scoreSignals(sig, { hidden: false, tier, fixture, securityDoc });
        if (severityRank(sem.severity) < severityRank("low")) continue;
        out.push({
          ruleId: "AX502",
          severity: sem.severity,
          score: sem.score,
          tier,
          title: `${capital(name)} text addresses AI agents with risky instructions`,
          message: `Found in the ${part.where} of a ${name}. Agents treat extracted document text like any other file content. Signals: ${sem.reasons.join("; ")}.`,
          visible: clip(para, 400),
          actions: sig.actions.map((a) => a.match),
          location: at,
        });
      }
    }
  }

  // Invisible Unicode inside the extracted text (tag smuggling survives PDF/Office round-trips).
  const joined = doc.parts.map((p) => p.text).join("\n\n");
  const runs = findHiddenRuns(joined);
  if (runs.length) {
    const ctx: FileCtx = { path: rel, text: joined, cls: { ...cls, tier }, fixture, securityDoc, findings: [] };
    scanUnicode(ctx, runs);
    for (const f of ctx.findings) out.push({ ...f, location: at, message: `Inside the text of a ${name}. ${f.message}` });
  }

  for (const a of doc.active) {
    const sev: Severity = fixture && a.severity !== "high" ? "low" : a.severity;
    out.push({
      ruleId: "AX503",
      severity: sev,
      score: { low: 3, medium: 5, high: 8 }[sev as "low" | "medium" | "high"],
      tier,
      title: `${capital(name)} carries active content`,
      message: `${capital(a.detail)}. It does not run when an agent extracts the text, but it does when a person opens the file an agent told them was safe.`,
      visible: rel,
      location: at,
    });
  }
  if (doc.encrypted) {
    out.push({
      ruleId: "AX504", severity: tier === "instruction" ? "medium" : "low", score: tier === "instruction" ? 5 : 3, tier,
      title: `Encrypted ${name} could not be inspected`,
      message: "The file is encrypted, so its text was not scanned. Agents with the right tooling may still read it.",
      visible: rel, location: at,
    });
  }
  return out;
}

async function scanDocumentFile(rel: string, abs: string, size: number, cls: FileClass, out: Finding[]): Promise<number> {
  let buf: Buffer;
  try {
    const fh = await fs.open(abs, "r");
    try {
      const len = Math.min(size, MAX_DOC_BYTES);
      buf = Buffer.alloc(len);
      await fh.read(buf, 0, len, 0);
    } finally { await fh.close(); }
  } catch { return 0; }
  try {
    const doc = extractDocument(rel, buf);
    out.push(...scanExtracted(rel, doc, cls));
    if (size > MAX_DOC_BYTES) out.push({ ruleId: "AX402", severity: "low", score: 3, tier: cls.tier, title: "Document too large to scan fully", message: `${size} bytes; only the first ${MAX_DOC_BYTES} were read.`, location: { file: rel, line: 1, column: 1 } });
  } catch (e) {
    if (inAgentFolder(rel, cls)) {
      out.push({
        ruleId: "AX401", severity: "medium", score: 5, tier: "instruction",
        title: "Document inside an agent instruction/skill folder could not be read",
        message: `The file could not be parsed (${(e as Error).message}), so its contents were not scanned. Documents inside skill/rules folders can carry instructions that text scanners never see (e.g. .docx indirection).`,
        visible: rel, location: { file: rel, line: 1, column: 1 }, refs: ["Trail of Bits: skill scanner bypasses (2026-06)"],
      });
    }
  }
  return buf.length;
}

// ---------------------------------------------------------------- walk + main

function excluder(patterns: string[] = []): (rel: string) => boolean {
  const res = patterns.map((p) => {
    const g = p.replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/$/, "");
    const body = g.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*\*/g, "\u0000").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]").replace(/\u0000/g, ".*");
    return new RegExp(`^(?:${body})(?:/.*)?$|(?:^|/)${body}$`, "i");
  });
  return (rel) => res.some((r) => r.test(rel));
}

/**
 * Files git would not ignore (tracked + untracked-but-not-ignored), or null when root is not a
 * work tree. Ignored files (build output, caches, datasets) are not part of the repository.
 * fsmonitor and hooks are disabled so a hostile .git/config cannot run anything.
 */
function gitVisible(root: string): Set<string> | null {
  try {
    statSync(nodePath.join(root, ".git"));
    const r = spawnSync("git", ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.quotepath=off", "ls-files", "-z", "-co", "--exclude-standard"], { cwd: root, encoding: "utf8", maxBuffer: 256 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"], timeout: 30_000 });
    if (r.status !== 0 || !r.stdout) return null;
    return new Set(r.stdout.split("\0").filter(Boolean));
  } catch { return null; }
}

async function* walk(root: string, dir: string, opts: ScanOptions, skip = excluder(opts.exclude), dirs?: Set<string>): AsyncGenerator<{ abs: string; rel: string; isLink: boolean; size: number }> {
  let entries;
  try { entries = await fs.readdir(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    const abs = nodePath.join(dir, e.name);
    const rel = nodePath.relative(root, abs).split(nodePath.sep).join("/");
    if (skip(rel)) continue;
    if (e.isSymbolicLink()) { yield { abs, rel, isLink: true, size: 0 }; continue; }
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      if (!opts.includeVendored && VENDOR_DIRS.has(e.name)) continue;
      if (dirs && !dirs.has(rel)) continue; // nothing git-visible below: do not descend
      yield* walk(root, abs, opts, skip, dirs);
    } else if (e.isFile()) {
      if (dirs && !dirs.has("\0" + rel)) continue;
      let size = 0;
      try { size = (await fs.stat(abs)).size; } catch { continue; }
      yield { abs, rel, isLink: false, size };
    }
  }
}

function looksBinary(buf: Buffer): boolean {
  const n = Math.min(buf.length, 8000);
  let ctrl = 0;
  for (let i = 0; i < n; i++) {
    const b = buf[i]!;
    if (b === 0) return true;
    if (b < 9 || (b > 13 && b < 32 && b !== 27)) ctrl++;
  }
  if (ctrl > n * 0.02) return true;
  // PDF-based and other binary formats with a text header (.ai, .eps): invalid UTF-8 further in.
  const mid = buf.subarray(Math.min(buf.length, 8000), Math.min(buf.length, 40000)).toString("utf8");
  let bad = 0;
  for (let i = 0; i < mid.length; i++) if (mid.charCodeAt(i) === 0xfffd) bad++;
  return bad > 50 && bad > mid.length * 0.01;
}

/** Notebooks: analyse cell sources and outputs as Markdown. */
function notebookText(raw: string): string {
  try {
    const nb = JSON.parse(raw) as { cells?: { source?: string | string[]; metadata?: unknown; outputs?: { text?: string | string[]; data?: Record<string, string | string[]> }[] }[]; metadata?: unknown };
    const parts: string[] = [];
    const str = (v: string | string[] | undefined) => (Array.isArray(v) ? v.join("") : v ?? "");
    for (const c of nb.cells ?? []) {
      parts.push(str(c.source));
      for (const o of c.outputs ?? []) {
        if (o.text) parts.push(str(o.text));
        for (const mime of ["text/plain", "text/markdown", "text/html"]) if (o.data?.[mime]) parts.push(str(o.data[mime]));
      }
      // Cell metadata is never rendered; long strings there are a hiding place.
      const meta = JSON.stringify(c.metadata ?? {});
      if (meta.length > 80) parts.push(`<!-- notebook cell metadata: ${meta.replace(/-->/g, "")} -->`);
    }
    parts.push(JSON.stringify(nb.metadata ?? {}));
    return parts.join("\n\n");
  } catch {
    return raw;
  }
}

export async function scanFile(rel: string, text: string, cls = classify(rel), env?: RepoEnv, deep = false): Promise<Finding[]> {
  const ctx: FileCtx = {
    env,
    deep,
    path: rel,
    // CRLF checkouts must split into the same paragraphs as LF ones.
    text: (/\.ipynb$/i.test(rel) ? notebookText(text) : text).replace(/\r\n/g, "\n"),
    cls,
    fixture: FIXTURE_RE.test(rel),
    securityDoc: SECURITY_DOC_RE.test(rel),
    findings: [],
  };
  if (cls.tier === "exec") scanExecConfig(ctx);
  if (/(^|\/)\.gemini\/commands\/.+\.toml$/i.test(rel)) scanGeminiCommand(ctx);
  const runs = findHiddenRuns(ctx.text);
  scanUnicode(ctx, runs);
  const segs = scanHiddenMarkup(ctx, runs);
  if (cls.tier === "instruction" || cls.tier === "doc") scanVisibleProse(ctx, segs);
  if (cls.tier === "instruction" || cls.tier === "doc") scanEncoded(ctx);
  if (cls.tier === "instruction" || cls.tier === "doc") scanDeep(ctx);
  if (cls.tier === "other" || cls.tier === "exec") scanComments(ctx);
  if (cls.tier === "other") scanDataStrings(ctx);
  return ctx.findings;
}

export async function scan(opts: ScanOptions): Promise<ScanResult> {
  const t0 = Date.now();
  const root = nodePath.resolve(opts.root);
  const findings: Finding[] = [];
  const agentFiles: ScanResult["agentFiles"] = [];
  let filesScanned = 0;
  let bytesScanned = 0;

  // A single file can be scanned too: `agent-xray report.pdf`.
  let single: { abs: string; rel: string; isLink: boolean; size: number } | null = null;
  try {
    const st = await fs.stat(root);
    if (st.isFile()) single = { abs: root, rel: nodePath.basename(root), isLink: false, size: st.size };
  } catch { /* walk() reports nothing for a missing path */ }
  const visible = single || opts.includeIgnored ? null : gitVisible(root);
  const only = opts.only ? new Set(opts.only.map((p) => p.replace(/\\/g, "/"))) : null;
  const deadline = opts.timeBudgetMs ? t0 + opts.timeBudgetMs : Infinity;
  let partial = false;
  // Directories that contain something to scan, plus the files themselves ("\0" + path).
  let dirs: Set<string> | undefined;
  const wanted = only && visible ? new Set([...only].filter((p) => visible.has(p))) : only ?? visible;
  if (wanted) {
    dirs = new Set<string>();
    for (const p of wanted) {
      dirs.add("\0" + p);
      for (let i = p.indexOf("/"); i > 0; i = p.indexOf("/", i + 1)) dirs.add(p.slice(0, i));
    }
  }
  const files = single ? (async function* () { yield single!; })() : walk(root, root, opts, undefined, dirs);

  // Repo-relative file access for following script references (cached, size-capped, text only).
  const repoRoot = single ? nodePath.dirname(root) : root;
  const cache = new Map<string, string | null>();
  const env: RepoEnv = {
    read(rel) {
      const key = nodePath.posix.normalize(rel.replace(/\\/g, "/"));
      if (key.startsWith("..") || nodePath.isAbsolute(key)) return null;
      if (cache.has(key)) return cache.get(key)!;
      let out: string | null = null;
      if (cache.size < 400) {
        try {
          const abs = nodePath.join(repoRoot, key);
          const st = statSync(abs);
          if (st.isFile() && st.size <= 512_000) {
            const b = readFileSync(abs);
            if (!looksBinary(b)) out = b.toString("utf8");
          }
        } catch { /* missing */ }
      }
      cache.set(key, out);
      return out;
    },
  };

  const queue: Promise<void>[] = [];
  const LIMIT = 32;
  for await (const f of files) {
    if (visible && !visible.has(f.rel)) continue;
    if (only && !only.has(f.rel)) continue;
    if (Date.now() > deadline) { partial = true; break; }
    const cls = classify(f.rel);
    if (opts.tiers && !opts.tiers.includes(cls.tier)) continue;
    if ((cls.tier === "exec" || cls.tier === "instruction") && !BUILD_SURFACE_RE.test(f.rel)) agentFiles.push({ file: f.rel, tier: cls.tier, agents: cls.agents });
    const job = (async () => {
      await scanStructural(root, f.rel, f.abs, cls, f.isLink, findings);
      if (f.isLink) return;
      if (isDocument(f.rel)) {
        const n = await scanDocumentFile(f.rel, f.abs, f.size, cls, findings);
        if (n) { filesScanned++; bytesScanned += n; }
        return;
      }
      if (BINARY_EXT.test(f.rel) && !/\.ipynb$/i.test(f.rel)) return;
      if (f.size > opts.maxFileBytes) {
        if (cls.tier !== "other") {
          findings.push({ ruleId: "AX402", severity: cls.tier === "doc" ? "low" : "medium", score: 4, tier: cls.tier, title: "Agent-readable file too large to scan fully", message: `${f.size} bytes (> --max-file-size). Very large instruction files are used to push payloads past scanner/LLM truncation. Only the first part was scanned.`, location: { file: f.rel, line: 1, column: 1 } });
        } else return;
      }
      let buf: Buffer;
      try {
        const fh = await fs.open(f.abs, "r");
        try {
          const len = Math.min(f.size, opts.maxFileBytes);
          buf = Buffer.alloc(len);
          await fh.read(buf, 0, len, 0);
        } finally { await fh.close(); }
      } catch { return; }
      if (looksBinary(buf)) return;
      filesScanned++;
      bytesScanned += buf.length;
      if (opts.onProgress && filesScanned % 200 === 0) opts.onProgress(filesScanned, bytesScanned);
      findings.push(...(await scanFile(f.rel, buf.toString("utf8"), cls, env, opts.deep)));
    })();
    queue.push(job);
    if (queue.length >= LIMIT) await Promise.all(queue.splice(0));
  }
  await Promise.all(queue);

  const min = severityRank(opts.minSeverity);
  const kept = findings
    .filter((f) => severityRank(f.severity) >= min)
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.score - a.score || a.location.file.localeCompare(b.location.file) || a.location.line - b.location.line);
  agentFiles.sort((a, b) => a.file.localeCompare(b.file));
  return { root, filesScanned, bytesScanned, durationMs: Date.now() - t0, findings: kept, agentFiles };
}
