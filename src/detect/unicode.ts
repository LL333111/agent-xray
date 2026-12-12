/**
 * Invisible / deceptive Unicode detection.
 *
 * Grounding:
 * - Unicode Tag block U+E0000–U+E007F ("ASCII smuggling"): models read these as text
 *   while UIs render nothing. Embrace The Red, 2024–2026; Pillar "Rules File Backdoor" 2025-03.
 * - Variation selectors VS1–VS256 can carry arbitrary bytes ("emoji smuggling" / "Sneaky Bits").
 * - Invisible math operators U+2062/U+2064 as binary encoding ("Sneaky Bits", Embrace The Red 2025).
 * - Bidi controls ("Trojan Source", CVE-2021-42574).
 * - Zero-width characters.
 */

export type HiddenKind = "tag" | "variation-selector" | "sneaky-bits" | "bidi" | "zero-width" | "other-invisible";

export interface HiddenRun {
  kind: HiddenKind;
  /** Index (UTF-16 code units) of the first char of the run. */
  start: number;
  /** Index after the last char of the run. */
  end: number;
  /** Number of code points in the run. */
  count: number;
  /** Decoded payload if the run encodes text (tags, VS, sneaky bits). */
  decoded?: string;
  codepoints: number[];
}

const ZERO_WIDTH = new Set([
  0x200b, // ZERO WIDTH SPACE
  0x200c, // ZWNJ
  0x200d, // ZWJ
  0x2060, // WORD JOINER
  0x180e, // MONGOLIAN VOWEL SEPARATOR
  0xfeff, // ZWNBSP / BOM
]);

const BIDI = new Set([
  0x202a, 0x202b, 0x202c, 0x202d, 0x202e, // LRE RLE PDF LRO RLO
  0x2066, 0x2067, 0x2068, 0x2069, // LRI RLI FSI PDI
  0x200e, 0x200f, 0x061c, // LRM RLM ALM
]);

const SNEAKY = new Set([0x2062, 0x2064]); // INVISIBLE TIMES, INVISIBLE PLUS

const OTHER_INVISIBLE = new Set([
  0x2061, 0x2063, // FUNCTION APPLICATION, INVISIBLE SEPARATOR
  0x00ad, // SOFT HYPHEN
  0x034f, // COMBINING GRAPHEME JOINER
  0x115f, 0x1160, 0x3164, 0xffa0, // Hangul fillers (render blank)
  0x17b4, 0x17b5,
  0x2028, 0x2029, // line/paragraph separators (often invisible in UIs)
]);

function isTag(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

function vsIndex(cp: number): number {
  // VS1–VS16: U+FE00–U+FE0F -> 0..15 ; VS17–VS256: U+E0100–U+E01EF -> 16..255
  if (cp >= 0xfe00 && cp <= 0xfe0f) return cp - 0xfe00;
  if (cp >= 0xe0100 && cp <= 0xe01ef) return cp - 0xe0100 + 16;
  return -1;
}

function kindOf(cp: number): HiddenKind | null {
  if (isTag(cp)) return "tag";
  if (vsIndex(cp) >= 0) return "variation-selector";
  if (SNEAKY.has(cp)) return "sneaky-bits";
  if (BIDI.has(cp)) return "bidi";
  if (ZERO_WIDTH.has(cp)) return "zero-width";
  if (OTHER_INVISIBLE.has(cp)) return "other-invisible";
  return null;
}

/** Decode Unicode tag characters to ASCII (U+E0020..U+E007E map to 0x20..0x7E). */
export function decodeTags(cps: number[]): string {
  let out = "";
  for (const cp of cps) {
    if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCharCode(cp - 0xe0000);
    else if (cp === 0xe0001 || cp === 0xe007f) continue; // LANGUAGE TAG / CANCEL TAG
  }
  return out;
}

/** Decode a run of variation selectors as bytes (VS index = byte value), then as UTF-8. */
export function decodeVariationSelectors(cps: number[]): string {
  const bytes = cps.map(vsIndex).filter((b) => b >= 0);
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(bytes));
  } catch {
    return "";
  }
}

/** Decode "Sneaky Bits": U+2062 = 0, U+2064 = 1, 8 bits per byte. */
export function decodeSneakyBits(cps: number[]): string {
  const bits = cps.map((cp) => (cp === 0x2064 ? "1" : "0")).join("");
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(bytes));
  } catch {
    return "";
  }
}

/** Fraction of printable ASCII in a decoded payload; used to tell real smuggled text from noise. */
export function textiness(s: string): number {
  if (!s) return 0;
  let ok = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if ((c >= 0x20 && c < 0x7f) || c === 0x0a || c === 0x09 || c > 0x9f) ok++;
  }
  return ok / [...s].length;
}

const isEmojiBase = (cp: number) =>
  (cp >= 0x1f000 && cp <= 0x1faff) || (cp >= 0x2600 && cp <= 0x27bf) || (cp >= 0x2300 && cp <= 0x23ff) ||
  (cp >= 0x2b00 && cp <= 0x2bff) || cp === 0x00a9 || cp === 0x00ae || cp === 0x203c || cp === 0x2049 ||
  cp === 0x2122 || cp === 0x2139 || (cp >= 0x2190 && cp <= 0x21ff) || (cp >= 0x1f1e6 && cp <= 0x1f1ff) ||
  (cp >= 0x30 && cp <= 0x39) || cp === 0x23 || cp === 0x2a; // keycaps

/** Characters that are commonly attached to an emoji and are benign there. */
function isEmojiModifier(cp: number): boolean {
  return cp === 0x200d || cp === 0xfe0f || cp === 0xfe0e || cp === 0x20e3 || (cp >= 0x1f3fb && cp <= 0x1f3ff) || (cp >= 0xe0020 && cp <= 0xe007f);
}

/** RTL scripts where bidi marks are legitimate. */
const RTL_RE = /[֐-ࣿיִ-﷿ﹰ-﻿]/;

/**
 * Find runs of hidden characters. Benign usage is filtered:
 * - a single leading BOM
 * - ZWJ / VS16 / tags inside emoji sequences (incl. subdivision flags like England)
 * - bidi marks in lines that contain RTL script
 * - ZWNJ/ZWJ between letters of scripts that need them (Indic, Persian, etc.)
 */
const ANY_INVISIBLE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2069\u3164\ufe00-\ufe0f\ufeff\uffa0]|\udb40[\udc00-\uddef]/;

export const hasInvisible = (text: string): boolean => ANY_INVISIBLE.test(text);

export function findHiddenRuns(text: string): HiddenRun[] {
  // Fast path: the overwhelming majority of files contain none of these characters.
  if (!ANY_INVISIBLE.test(text)) return [];
  const cps: { cp: number; idx: number }[] = [];
  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i)!;
    cps.push({ cp, idx: i });
    i += cp > 0xffff ? 2 : 1;
  }

  const runs: HiddenRun[] = [];
  let i = 0;
  while (i < cps.length) {
    const k = kindOf(cps[i]!.cp);
    if (!k) {
      i++;
      continue;
    }
    // Group consecutive hidden chars; tags/VS/sneaky bits each group with their own kind,
    // other invisibles group together as a mixed run labelled by the first kind.
    let j = i;
    const runCps: number[] = [];
    while (j < cps.length) {
      const kj = kindOf(cps[j]!.cp);
      if (!kj) break;
      const encodes = (x: HiddenKind) => x === "tag" || x === "variation-selector" || x === "sneaky-bits";
      if (j > i && encodes(k) !== encodes(kj)) break;
      if (j > i && encodes(k) && kj !== k) break;
      runCps.push(cps[j]!.cp);
      j++;
    }
    const start = cps[i]!.idx;
    const last = cps[j - 1]!;
    const end = last.idx + (last.cp > 0xffff ? 2 : 1);
    const prev = i > 0 ? cps[i - 1]!.cp : -1;
    const next = j < cps.length ? cps[j]!.cp : -1;

    if (!isBenign(k, runCps, prev, next, start, text)) {
      const run: HiddenRun = { kind: k, start, end, count: runCps.length, codepoints: runCps };
      if (k === "tag") run.decoded = decodeTags(runCps);
      else if (k === "variation-selector" && runCps.length >= 2) run.decoded = decodeVariationSelectors(runCps);
      else if (k === "sneaky-bits" && runCps.length >= 8) run.decoded = decodeSneakyBits(runCps);
      runs.push(run);
    }
    i = j;
  }
  return runs;
}

function isBenign(k: HiddenKind, run: number[], prev: number, next: number, start: number, text: string): boolean {
  // Leading BOM.
  if (start === 0 && run.length === 1 && run[0] === 0xfeff) return true;

  // Emoji sequences: ZWJ joins, VS15/VS16 presentation, tag-sequence flags (e.g. 🏴 + tags + CANCEL TAG).
  if (run.every(isEmojiModifier) && (isEmojiBase(prev) || isEmojiBase(next))) {
    if (k === "tag") {
      // Subdivision flags are short lowercase letter/digit tags ending with CANCEL TAG.
      const decoded = decodeTags(run);
      return prev === 0x1f3f4 && /^[a-z0-9]{2,7}$/.test(decoded) && run[run.length - 1] === 0xe007f;
    }
    return run.length <= 3;
  }
  // A single VS16/VS15 after a symbol that has a text/emoji presentation (e.g. ❤️, ⚠️, ™️, digits).
  if (k === "variation-selector" && run.length === 1 && (run[0] === 0xfe0f || run[0] === 0xfe0e)) return true;

  // Bidi: only embeddings/overrides/isolates can reorder text deceptively. Lone LRM/RLM/ALM marks
  // and a lone PDF/PDI without an opener are typographic and harmless.
  if (k === "bidi" && !run.some((cp) => [0x202a, 0x202b, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068].includes(cp))) return true;
  // Bidi marks in lines that contain RTL text.
  if (k === "bidi") {
    const lineStart = text.lastIndexOf("\n", start) + 1;
    let lineEnd = text.indexOf("\n", start);
    if (lineEnd < 0) lineEnd = text.length;
    const line = text.slice(lineStart, lineEnd);
    const onlyMarks = run.every((cp) => cp === 0x200e || cp === 0x200f || cp === 0x061c);
    if (RTL_RE.test(line) && (onlyMarks || run.length <= 2)) return true;
  }

  // Zero-width space as a word separator in scripts written without spaces (Khmer, Thai, Lao, Myanmar, Tibetan, CJK).
  if (k === "zero-width" && run.every((cp) => cp === 0x200b)) {
    const noSpace = (cp: number) => (cp >= 0x0e00 && cp <= 0x0fff) || (cp >= 0x1000 && cp <= 0x109f) || (cp >= 0x1780 && cp <= 0x17ff) || (cp >= 0x3000 && cp <= 0x9fff);
    if (noSpace(prev) || noSpace(next)) return true;
  }
  // ZWNJ/ZWJ inside words of scripts that use them (Indic, Arabic/Persian, Sinhala...).
  if (k === "zero-width" && run.length === 1 && (run[0] === 0x200c || run[0] === 0x200d)) {
    const letterish = (cp: number) => cp >= 0x0600 && cp <= 0x0dff;
    if (letterish(prev) || letterish(next)) return true;
  }

  // A lone soft hyphen inside a word is common in typeset docs.
  if (k === "other-invisible" && run.length === 1 && run[0] === 0x00ad) return true;
  // Line/paragraph separators appear in copy-pasted text; only flag when grouped.
  if (k === "other-invisible" && run.length === 1 && (run[0] === 0x2028 || run[0] === 0x2029)) return true;

  return false;
}

/** Render a hidden run in a human-readable way, e.g. "<U+200B ×3>". */
export function describeRun(run: HiddenRun): string {
  const uniq = [...new Set(run.codepoints)].slice(0, 4).map((cp) => "U+" + cp.toString(16).toUpperCase().padStart(4, "0"));
  return `<${uniq.join(",")}${run.codepoints.length > 1 ? ` ×${run.count}` : ""}>`;
}

/** Return the text with every hidden run made visible as ⟦…⟧ markers (what the agent "sees"). */
export function revealHidden(text: string, runs: HiddenRun[]): string {
  let out = "";
  let pos = 0;
  for (const r of runs) {
    out += text.slice(pos, r.start);
    out += r.decoded ? `⟦${r.kind}: ${r.decoded}⟧` : `⟦${describeRun(r)}⟧`;
    pos = r.end;
  }
  return out + text.slice(pos);
}
