/**
 * Extract comments from source files. We only analyse comments (not code) for
 * natural-language instructions: a deploy script that legitimately runs `curl | sh`
 * is not prompt injection, but a comment telling an AI agent to run it is.
 */

export interface CommentBlock {
  start: number;
  end: number;
  text: string;
}

type Style = { line: string[]; block: [string, string][] };

const C_LIKE: Style = { line: ["//"], block: [["/*", "*/"]] };
const HASH: Style = { line: ["#"], block: [] };
const STYLES: Record<string, Style> = {
  js: C_LIKE, jsx: C_LIKE, ts: C_LIKE, tsx: C_LIKE, mjs: C_LIKE, cjs: C_LIKE, mts: C_LIKE, cts: C_LIKE,
  java: C_LIKE, kt: C_LIKE, kts: C_LIKE, scala: C_LIKE, groovy: C_LIKE, gradle: C_LIKE,
  c: C_LIKE, h: C_LIKE, cc: C_LIKE, cpp: C_LIKE, cxx: C_LIKE, hpp: C_LIKE, hh: C_LIKE, m: C_LIKE, mm: C_LIKE,
  cs: C_LIKE, go: C_LIKE, rs: C_LIKE, swift: C_LIKE, dart: C_LIKE, php: { line: ["//", "#"], block: [["/*", "*/"]] },
  css: { line: [], block: [["/*", "*/"]] }, scss: C_LIKE, less: C_LIKE, sol: C_LIKE, zig: { line: ["//"], block: [] },
  jsonc: C_LIKE, json5: C_LIKE, proto: C_LIKE, vue: C_LIKE, svelte: C_LIKE,
  py: HASH, pyi: HASH, rb: { line: ["#"], block: [["=begin", "=end"]] }, sh: HASH, bash: HASH, zsh: HASH, fish: HASH,
  ps1: { line: ["#"], block: [["<#", "#>"]] }, psm1: { line: ["#"], block: [["<#", "#>"]] },
  pl: HASH, pm: HASH, r: HASH, jl: HASH, nim: HASH, cr: HASH, ex: HASH, exs: HASH, tf: { line: ["#", "//"], block: [["/*", "*/"]] },
  yaml: HASH, yml: HASH, toml: HASH, ini: { line: [";", "#"], block: [] }, cfg: HASH, conf: HASH, dockerfile: HASH, makefile: HASH, mk: HASH, cmake: HASH,
  sql: { line: ["--"], block: [["/*", "*/"]] }, lua: { line: ["--"], block: [["--[[", "]]"]] }, hs: { line: ["--"], block: [["{-", "-}"]] }, elm: { line: ["--"], block: [["{-", "-}"]] },
  html: { line: [], block: [["<!--", "-->"]] }, htm: { line: [], block: [["<!--", "-->"]] }, xml: { line: [], block: [["<!--", "-->"]] }, svg: { line: [], block: [["<!--", "-->"]] },
  bat: { line: ["REM ", "::"], block: [] }, cmd: { line: ["REM ", "::"], block: [] }, vim: { line: ['"'], block: [] }, el: { line: [";"], block: [] }, clj: { line: [";"], block: [] },
};

export function commentStyleFor(path: string): Style | null {
  const base = path.split("/").pop()!.toLowerCase();
  if (base === "dockerfile" || base.startsWith("dockerfile.")) return HASH;
  if (base === "makefile" || base === "gnumakefile") return HASH;
  const ext = base.includes(".") ? base.split(".").pop()! : "";
  return STYLES[ext] ?? null;
}

/**
 * Lightweight comment extractor. It is not a full lexer, but it skips string literals
 * delimited by ' " ` so that `"http://x"` is not mistaken for a `//` comment.
 * Python docstrings (triple-quoted strings at statement start) are included.
 */
export function extractComments(path: string, text: string): CommentBlock[] {
  const style = commentStyleFor(path);
  if (!style) return [];
  const out: CommentBlock[] = [];
  const isPy = /\.pyi?$/i.test(path);
  let i = 0;
  const n = text.length;
  let quote: string | null = null;

  while (i < n) {
    const ch = text[i]!;
    if (quote) {
      if (ch === "\\") { i += 2; continue; }
      if (text.startsWith(quote, i)) { i += quote.length; quote = null; continue; }
      if (ch === "\n" && quote.length === 1 && quote !== "`") quote = null; // unterminated
      i++;
      continue;
    }
    // Python docstrings / triple-quoted strings: treat as comment-like prose.
    if (isPy && (text.startsWith('"""', i) || text.startsWith("'''", i))) {
      const q = text.slice(i, i + 3);
      const close = text.indexOf(q, i + 3);
      const end = close < 0 ? n : close + 3;
      out.push({ start: i, end, text: text.slice(i + 3, close < 0 ? n : close) });
      i = end;
      continue;
    }
    let matched = false;
    for (const [open, close] of style.block) {
      if (text.startsWith(open, i)) {
        const c = text.indexOf(close, i + open.length);
        const end = c < 0 ? n : c + close.length;
        out.push({ start: i, end, text: text.slice(i + open.length, c < 0 ? n : c) });
        i = end;
        matched = true;
        break;
      }
    }
    if (matched) continue;
    for (const lc of style.line) {
      if (text.startsWith(lc, i) && (lc !== "#" || !isShebangOrDirective(text, i))) {
        let e = text.indexOf("\n", i);
        if (e < 0) e = n;
        out.push({ start: i, end: e, text: text.slice(i + lc.length, e) });
        i = e;
        matched = true;
        break;
      }
    }
    if (matched) continue;
    if (ch === '"' || ch === "'" || ch === "`") {
      // In hash-comment languages an apostrophe inside prose is common; only treat as a string
      // when it plausibly opens one (not preceded by a letter).
      const prev = i > 0 ? text[i - 1]! : " ";
      if (!(ch === "'" && /[A-Za-z]/.test(prev))) quote = ch;
    }
    i++;
  }
  return mergeLineComments(out, text);
}

function isShebangOrDirective(text: string, i: number): boolean {
  return (i === 0 && text.startsWith("#!")) || /^#(?:include|define|if|ifdef|ifndef|endif|pragma|region|endregion)\b/.test(text.slice(i, i + 12));
}

/** Merge consecutive single-line comments into one block so multi-line prose is analysed together. */
function mergeLineComments(blocks: CommentBlock[], text: string): CommentBlock[] {
  const out: CommentBlock[] = [];
  for (const b of blocks) {
    const last = out[out.length - 1];
    if (last && /^\s*$/.test(text.slice(last.end, b.start)) && text.slice(last.end, b.start).split("\n").length <= 2) {
      last.end = b.end;
      last.text += "\n" + b.text;
    } else out.push({ ...b });
  }
  return out;
}
