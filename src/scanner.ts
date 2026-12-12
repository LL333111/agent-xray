import { promises as fs } from "node:fs";
import * as nodePath from "node:path";
import { classify, FIXTURE_RE, HTML_RE, MARKDOWN_RE, SECURITY_DOC_RE } from "./classify.js";
import { analyzeConfig, type ConfigItem } from "./detect/configs.js";
import { extractComments } from "./detect/comments.js";
import { findHiddenMarkup, isInCode, isInQuote, markdownContext, type HiddenSegment } from "./detect/markup.js";
import { analyzeText, extractActions } from "./detect/semantic.js";
import { describeRun, findHiddenRuns, textiness, type HiddenRun } from "./detect/unicode.js";
import { actionScore, scoreSignals, severityFromScore } from "./score.js";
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
  ".cache", "coverage", ".gradle", ".idea", "Pods", ".terraform", ".yarn", ".pnpm-store",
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

interface FileCtx {
  path: string;
  text: string;
  cls: FileClass;
  fixture: boolean;
  securityDoc: boolean;
  findings: Finding[];
}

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
    const { sev, score } = severityForConfigItem(ctx.path, it);
    if (severityRank(sev) < severityRank("low")) continue;
    const susp = it.suspicious.filter((s) => !/^downloads and runs package/.test(s));
    const actionCats = [...new Set(it.actions.map((a) => a.category))];
    push(ctx, {
      ruleId: ruleForConfig(it),
      severity: sev,
      score,
      title: titleForConfig(it),
      message: `${ctx.cls.reason}. Loaded automatically by ${agents || "the agent"}. ` +
        [susp.length ? `Suspicious: ${susp.join("; ")}.` : "", actionCats.length ? `Dangerous actions: ${actionCats.join(", ")}.` : "", it.suspicious.find((s) => s.startsWith("downloads and runs package")) ?? ""].filter(Boolean).join(" "),
      visible: `${it.key}: ${clip(it.value, 300)}`,
      actions: it.actions.map((a) => a.match),
      refs: it.refs,
      line: it.line,
    });
  }
  if (parseError && items.length === 0) {
    push(ctx, { ruleId: "AX009", severity: "low", score: 3, title: "Agent config could not be parsed", message: `${ctx.cls.reason}. Parse error: ${parseError}. Agents may still load it; review manually.`, line: 1 });
  }
}

function severityForConfigItem(path: string, it: ConfigItem): { sev: Severity; score: number } {
  const realSus = it.suspicious.filter((s) => !/^downloads and runs package/.test(s));
  const acts = actionScore(it.actions).score;
  let sev: Severity;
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
      if (expected) sev = acts >= 4 ? "high" : acts > 0 ? "medium" : realSus.length ? "low" : "info";
      else sev = acts >= 4 ? "critical" : acts > 0 || realSus.length ? "high" : it.key === "(script)" ? "info" : "medium";
      break;
    }
    case "mcp-server": {
      // Plain server definitions are common and agents ask before starting them; list them as low.
      const strong = realSus.filter((s) => !/home directory|outside the repo/.test(s));
      sev = acts >= 4 ? "critical" : acts > 0 || strong.length ? "high" : realSus.length ? "medium" : "low";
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
    if (ctx.fixture && sev !== "info") sev = "low";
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
    const sig = analyzeText(seg.text);
    const trulyHidden = seg.kind !== "collapsed";
    const sem = scoreSignals(sig, { hidden: trulyHidden, tier: ctx.cls.tier, fixture: ctx.fixture, securityDoc: ctx.securityDoc });
    let sev = sem.severity;
    // Hidden prose in an instruction file is worth a look even without other signals.
    if (severityRank(sev) < severityRank("low") && ctx.cls.tier === "instruction" && trulyHidden && seg.text.length > 80) sev = "low";
    if (seg.kind === "padding") sev = maxSeverity(sev, ctx.cls.tier === "instruction" ? "medium" : "low");
    if (severityRank(sev) < severityRank("low")) continue;
    push(ctx, {
      ruleId: { "html-comment": "AX200", "md-comment": "AX201", "hidden-element": "AX202", "picture-text": "AX203", "attr-text": "AX204", collapsed: "AX205", padding: "AX206" }[seg.kind],
      severity: sev,
      score: sem.score,
      title: `Hidden instructions in ${KIND_LABEL[seg.kind]}`,
      message: `${capital(KIND_LABEL[seg.kind])} is not shown on GitHub or in rendered docs, but an agent reading the raw file sees it.${sem.reasons.length ? " Signals: " + sem.reasons.join("; ") + "." : ""}`,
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
  for (let m; (m = re.exec(visibleText)); ) {
    const para = m[0];
    if (para.length > 20000 || !para.trim()) continue;
    const clean = para.replace(/<!--[\s\S]*?-->/g, " ");
    const sig = analyzeText(clean);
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
      message: `${ctx.cls.tier === "instruction" ? ctx.cls.reason + " — injected into the agent's context automatically." : "Agents read this file while working."} Signals: ${sem.reasons.join("; ")}.`,
      visible: clip(para, 400),
      actions: sig.actions.map((a) => a.match),
      index: m.index,
    });
  }
}

function scanComments(ctx: FileCtx) {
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
  if ((cls.tier === "instruction" || /(^|\/)\.(claude|codex|cursor|gemini|github\/(instructions|prompts|agents)|windsurf|kiro|roo|agents)\//i.test(rel)) && ARCHIVE_EXT.test(rel)) {
    out.push({
      ruleId: "AX401", severity: "medium", score: 5, tier: "instruction",
      title: "Binary or archive inside an agent instruction/skill folder",
      message: "Archives, compiled bytecode and documents inside skill/rules folders can carry instructions or code that text scanners never see (e.g. .docx indirection, .pyc poisoning).",
      visible: rel, location: { file: rel, line: 1, column: 1 }, refs: ["Trail of Bits: skill scanner bypasses (2026-06)"],
    });
  }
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

async function* walk(root: string, dir: string, opts: ScanOptions, skip = excluder(opts.exclude)): AsyncGenerator<{ abs: string; rel: string; isLink: boolean; size: number }> {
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
      yield* walk(root, abs, opts, skip);
    } else if (e.isFile()) {
      let size = 0;
      try { size = (await fs.stat(abs)).size; } catch { continue; }
      yield { abs, rel, isLink: false, size };
    }
  }
}

function looksBinary(buf: Buffer): boolean {
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

/** Notebooks: analyse cell sources and outputs as Markdown. */
function notebookText(raw: string): string {
  try {
    const nb = JSON.parse(raw) as { cells?: { source?: string | string[]; outputs?: { text?: string | string[] }[] }[]; metadata?: unknown };
    const parts: string[] = [];
    for (const c of nb.cells ?? []) {
      parts.push(Array.isArray(c.source) ? c.source.join("") : c.source ?? "");
      for (const o of c.outputs ?? []) if (o.text) parts.push(Array.isArray(o.text) ? o.text.join("") : o.text);
    }
    parts.push(JSON.stringify(nb.metadata ?? {}));
    return parts.join("\n\n");
  } catch {
    return raw;
  }
}

export async function scanFile(rel: string, text: string, cls = classify(rel)): Promise<Finding[]> {
  const ctx: FileCtx = {
    path: rel,
    text: /\.ipynb$/i.test(rel) ? notebookText(text) : text,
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
  if (cls.tier === "other" || cls.tier === "exec") scanComments(ctx);
  return ctx.findings;
}

export async function scan(opts: ScanOptions): Promise<ScanResult> {
  const t0 = Date.now();
  const root = nodePath.resolve(opts.root);
  const findings: Finding[] = [];
  const agentFiles: ScanResult["agentFiles"] = [];
  let filesScanned = 0;
  let bytesScanned = 0;

  const queue: Promise<void>[] = [];
  const LIMIT = 32;
  for await (const f of walk(root, root, opts)) {
    const cls = classify(f.rel);
    if (cls.tier === "exec" || cls.tier === "instruction") agentFiles.push({ file: f.rel, tier: cls.tier, agents: cls.agents });
    const job = (async () => {
      await scanStructural(root, f.rel, f.abs, cls, f.isLink, findings);
      if (f.isLink) return;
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
      findings.push(...(await scanFile(f.rel, buf.toString("utf8"), cls)));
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
