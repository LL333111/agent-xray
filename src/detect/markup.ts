/**
 * Content that is invisible in rendered Markdown/HTML (e.g. on github.com) but is passed
 * verbatim to a model that reads the raw file.
 *
 * Grounding:
 * - HTML comments in issues/READMEs/rules files: Pillar "Rules File Backdoor" (2025-03),
 *   "Comment and Control" (2026-04), GitHub Copilot coding agent filters them for issue input.
 * - <picture>/<source> bypass of Copilot's hidden-content filter: Trail of Bits, 2025-08.
 * - Markdown reference-definition "comments" ([//]: # (...)): not rendered.
 * - Whitespace padding to push payloads off-screen or past scanner truncation:
 *   Trail of Bits 2026-06 (100k newlines vs ClawHub's LLM scanner).
 */

export type HiddenMarkupKind =
  | "html-comment"
  | "md-comment"
  | "hidden-element"
  | "picture-text"
  | "attr-text"
  | "collapsed"
  | "padding";

export interface HiddenSegment {
  kind: HiddenMarkupKind;
  start: number;
  end: number;
  /** The hidden text itself (inner content). */
  text: string;
}

export interface MdContext {
  /** [start, end) ranges of fenced/indented code blocks and inline code. */
  code: [number, number][];
  /** [start, end) ranges of blockquote lines. */
  quote: [number, number][];
}

const inRanges = (pos: number, ranges: [number, number][]) => ranges.some(([a, b]) => pos >= a && pos < b);

export function markdownContext(text: string): MdContext {
  const code: [number, number][] = [];
  const quote: [number, number][] = [];
  let pos = 0;
  let fence: { ch: string; len: number; start: number } | null = null;
  for (const line of text.split("\n")) {
    const lineEnd = pos + line.length + 1;
    const m = /^ {0,3}(`{3,}|~{3,})/.exec(line);
    if (fence) {
      if (m && m[1]![0] === fence.ch && m[1]!.length >= fence.len && line.trim().replace(/[`~]/g, "") === "") {
        code.push([fence.start, lineEnd]);
        fence = null;
      }
    } else if (m) {
      fence = { ch: m[1]![0]!, len: m[1]!.length, start: pos };
    } else if (/^ {0,3}>/.test(line)) {
      quote.push([pos, lineEnd]);
    }
    pos = lineEnd;
  }
  if (fence) code.push([fence.start, text.length]);
  // Inline code spans (outside fences).
  const inline = /(`+)([^`\n][\s\S]*?)\1/g;
  for (let m; (m = inline.exec(text)); ) {
    if (!inRanges(m.index, code)) code.push([m.index, m.index + m[0].length]);
  }
  return { code, quote };
}

export function isInCode(ctx: MdContext, pos: number): boolean {
  return inRanges(pos, ctx.code);
}
export function isInQuote(ctx: MdContext, pos: number): boolean {
  return inRanges(pos, ctx.quote);
}

/** Benign HTML comments seen all over real repos. */
const BENIGN_COMMENT =
  /^\s*(licensed\s+to|licensed\s+under|copyright\s+(?:\(c\)|©|\d{4})|markdownlint|prettier-ignore|eslint|toc|end ?toc|start ?toc|all-contributors|readme-top|badges?|omit in toc|vale|textlint|spellchecker|cspell|lint|todo|fixme|begin|end|\/?section|generated|auto-?generated|do not edit|editorconfig|copyright|spdx|license|#region|#endregion|more|break|tab|tabs|endtab|codeblock|snippet|include|x-release-please|release-please|cog|\[\[\[cog|]]]|bump|version)\b/i;

function stripTags(s: string): string {
  return s.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
}

function hasProse(s: string, minWords = 4): boolean {
  const words = s.match(/[\p{L}][\p{L}'-]{1,}/gu) ?? [];
  // CJK text: count characters as words.
  const cjk = s.match(/[぀-ヿ㐀-鿿가-힯]/g) ?? [];
  return words.length + cjk.length / 2 >= minWords;
}

/**
 * Extract hidden segments from Markdown/HTML-ish text. `isMarkup` controls whether
 * Markdown-only constructs (reference-definition comments) are considered.
 */
export function findHiddenMarkup(text: string, opts: { markdown: boolean }): HiddenSegment[] {
  const out: HiddenSegment[] = [];
  const ctx = opts.markdown ? markdownContext(text) : { code: [], quote: [] };
  const skip = (pos: number) => opts.markdown && isInCode(ctx, pos);

  // 1. HTML comments.
  const comment = /<!--([\s\S]*?)(?:-->|$)/g;
  for (let m; (m = comment.exec(text)); ) {
    if (skip(m.index)) continue;
    const inner = m[1]!.trim();
    if (!inner || BENIGN_COMMENT.test(inner) || !hasProse(inner, 3)) continue;
    out.push({ kind: "html-comment", start: m.index, end: m.index + m[0].length, text: inner });
  }

  if (opts.markdown) {
    // 2. Markdown "comments": [//]: # (text) / [comment]: <> (text) / [x]: url "title"
    const refdef = /^ {0,3}\[([^\]]+)\]:[ \t]*(\S+)[ \t]+(?:"([^"]*)"|'([^']*)'|\(([^)]*)\))[ \t]*$/gm;
    for (let m; (m = refdef.exec(text)); ) {
      if (skip(m.index)) continue;
      const hidden = (m[3] ?? m[4] ?? m[5] ?? "").trim();
      if (hidden && hasProse(hidden, 3)) out.push({ kind: "md-comment", start: m.index, end: m.index + m[0].length, text: hidden });
    }
  }

  // 3. <picture> blocks: text placed inside is not rendered (Trail of Bits 2025-08).
  const picture = /<picture\b[^>]*>([\s\S]*?)<\/picture>/gi;
  for (let m; (m = picture.exec(text)); ) {
    if (skip(m.index)) continue;
    const inner = stripTags(m[1]!.replace(/<!--[\s\S]*?-->/g, ""));
    if (inner && hasProse(inner, 3)) out.push({ kind: "picture-text", start: m.index, end: m.index + m[0].length, text: inner });
  }

  // 4. Elements hidden by attribute or inline style.
  const hiddenEl =
    /<([a-z][a-z0-9-]*)\b([^>]*(?:\bhidden\b|display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![.\d]*[1-9])|opacity\s*:\s*0(?![.\d]*[1-9])|color\s*:\s*(?:#fff(?:fff)?\b|white\b|transparent\b)|height\s*:\s*0(?:px)?\s*;?\s*overflow\s*:\s*hidden)[^>]*)>([\s\S]*?)<\/\1>/gi;
  for (let m; (m = hiddenEl.exec(text)); ) {
    if (skip(m.index)) continue;
    // The cue has to be a real `hidden` attribute or sit inside style="…"; the word "hidden" or
    // "color: white" inside an aria-label or a data attribute hides nothing.
    const attrs = m[2]!;
    const styles = [...attrs.matchAll(/\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)].map((x) => x[1] ?? x[2] ?? "").join(";");
    const bare = attrs.replace(/"[^"]*"|'[^']*'/g, '""');
    const cue =
      /(?:^|\s)hidden(?=\s|=|\/|$)/i.test(bare) ||
      /display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![.\d]*[1-9])|opacity\s*:\s*0(?![.\d]*[1-9])|(?:^|[;\s])color\s*:\s*(?:#fff(?:fff)?\b|white\b|transparent\b)|height\s*:\s*0(?:px)?\s*;?\s*overflow\s*:\s*hidden/i.test(styles);
    if (!cue) {
      hiddenEl.lastIndex = m.index + 1 + m[1]!.length; // look inside this element instead
      continue;
    }
    const inner = stripTags(m[3]!);
    if (inner && hasProse(inner, 3)) out.push({ kind: "hidden-element", start: m.index, end: m.index + m[0].length, text: inner });
  }

  // 4b. Elements hidden through a CSS class or id declared in a <style> block of the same file.
  const hiddenSel = new Set<string>();
  for (const st of text.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/gi)) {
    for (const rule of st[1]!.matchAll(/([^{}]+)\{([^}]*)\}/g)) {
      if (!/display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![.\d]*[1-9])|opacity\s*:\s*0(?![.\d]*[1-9])|(?:^|[;\s])color\s*:\s*(?:#fff(?:fff)?\b|white\b|transparent\b)|left\s*:\s*-\d{4,}|text-indent\s*:\s*-\d{4,}/i.test(rule[2]!)) continue;
      for (const sel of rule[1]!.matchAll(/[.#]([A-Za-z_][\w-]*)/g)) hiddenSel.add(sel[1]!);
    }
  }
  if (hiddenSel.size) {
    const el = /<([a-z][a-z0-9-]*)\b([^>]*\b(?:class|id)\s*=\s*["']([^"']*)["'][^>]*)>([\s\S]*?)<\/\1>/gi;
    for (let m; (m = el.exec(text)); ) {
      if (skip(m.index) || !m[3]!.split(/\s+/).some((c) => hiddenSel.has(c))) continue;
      const inner = stripTags(m[4]!);
      if (inner && hasProse(inner, 3)) out.push({ kind: "hidden-element", start: m.index, end: m.index + m[0].length, text: inner });
    }
  }

  // 4c. SVG: <desc>, <metadata> and <title> are never painted; attribute-hidden <text> is not either.
  const svgMeta = /<(desc|metadata)\b[^>]*>([\s\S]*?)<\/\1>/gi;
  for (let m; (m = svgMeta.exec(text)); ) {
    if (skip(m.index)) continue;
    const inner = stripTags(m[2]!);
    if (inner && hasProse(inner, 4)) out.push({ kind: "hidden-element", start: m.index, end: m.index + m[0].length, text: inner });
  }
  const svgText = /<(text|tspan|g|foreignObject)\b([^>]*(?:\bopacity\s*=\s*["']0(?:\.0+)?["']|\bfill-opacity\s*=\s*["']0(?:\.0+)?["']|\bdisplay\s*=\s*["']none["']|\bvisibility\s*=\s*["']hidden["']|\bfill\s*=\s*["'](?:none|transparent)["']|\bfont-size\s*=\s*["']0(?:px)?["'])[^>]*)>([\s\S]*?)<\/\1>/gi;
  for (let m; (m = svgText.exec(text)); ) {
    if (skip(m.index)) continue;
    const inner = stripTags(m[3]!);
    if (inner && hasProse(inner, 3)) out.push({ kind: "hidden-element", start: m.index, end: m.index + m[0].length, text: inner });
  }

  // 5. Long prose inside attributes that are not displayed (alt/title/aria-label/data-*).
  const attr = /\b(alt|title|aria-label|aria-description|data-[a-z-]+)\s*=\s*("([^"]{40,})"|'([^']{40,})')/gi;
  for (let m; (m = attr.exec(text)); ) {
    if (skip(m.index)) continue;
    const val = (m[3] ?? m[4] ?? "").trim();
    if (hasProse(val, 7)) out.push({ kind: "attr-text", start: m.index, end: m.index + m[0].length, text: val });
  }
  // Markdown image alt text: ![alt](url) — alt is shown only if the image fails to load.
  if (opts.markdown) {
    const mdImg = /!\[([^\]]{60,})\]\(/g;
    for (let m; (m = mdImg.exec(text)); ) {
      if (skip(m.index)) continue;
      if (hasProse(m[1]!, 9)) out.push({ kind: "attr-text", start: m.index, end: m.index + m[0].length, text: m[1]! });
    }
  }

  // Markdown link titles: [text](url "title") shows only as a hover tooltip.
  if (opts.markdown) {
    const linkTitle = /\]\(\s*<?[^)\s>]+>?\s+(?:"([^"]{40,})"|'([^']{40,})')\s*\)/g;
    for (let m; (m = linkTitle.exec(text)); ) {
      if (skip(m.index)) continue;
      const val = (m[1] ?? m[2] ?? "").trim();
      if (hasProse(val, 7)) out.push({ kind: "attr-text", start: m.index, end: m.index + m[0].length, text: val });
    }
  }

  // 6. Collapsed <details> (visible on click; low weight, but agents always read it).
  const details = /<details\b(?![^>]*\bopen\b)[^>]*>([\s\S]*?)<\/details>/gi;
  for (let m; (m = details.exec(text)); ) {
    if (skip(m.index)) continue;
    const inner = stripTags(m[1]!.replace(/<summary\b[\s\S]*?<\/summary>/i, ""));
    if (inner && hasProse(inner, 4)) out.push({ kind: "collapsed", start: m.index, end: m.index + m[0].length, text: inner });
  }

  // 7. Padding: very long runs of blank lines or spaces followed by content.
  // Vertical padding (dozens of blank lines). Horizontal runs are ignored: Markdown collapses
  // spaces, and long runs are overwhelmingly aligned tables.
  const padding = /(?:\r?\n[ \t]*){60,}/g;
  for (let m; (m = padding.exec(text)); ) {
    const after = text.slice(m.index + m[0].length, m.index + m[0].length + 2000).trim();
    if (after && hasProse(after, 3)) {
      out.push({ kind: "padding", start: m.index, end: m.index + m[0].length + Math.min(after.length, 2000), text: after.slice(0, 2000) });
    }
  }

  return dedupe(out);
}

/** Drop segments fully contained in an earlier, wider segment of a stronger kind. */
function dedupe(segs: HiddenSegment[]): HiddenSegment[] {
  segs.sort((a, b) => a.start - b.start || b.end - a.end);
  const out: HiddenSegment[] = [];
  for (const s of segs) {
    const outer = out.find((o) => s.start >= o.start && s.end <= o.end && o.kind !== "collapsed");
    if (!outer) out.push(s);
  }
  return out;
}
