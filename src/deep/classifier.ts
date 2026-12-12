/**
 * --deep: a small statistical classifier for visible prose that the rules cannot name.
 * Hashed word uni/bi-grams into a logistic regression; trained by scripts/train-deep.mjs on
 * public prompt-injection data and real repository documentation. Runs offline in microseconds.
 * It is a second opinion, never a verdict: its findings are capped at medium severity.
 */
import { MODEL } from "./model.js";

export const DIM = 1 << 16;

function fnv(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0) % DIM;
}

/** Sparse, L2-normalised, binary bag of word unigrams and bigrams. */
export function features(text: string): Map<number, number> {
  const toks = (text.toLowerCase().match(/[\p{L}][\p{L}'_-]*|[~$][\w./-]+|\.[a-z]{2,}[\w./-]*|--?[a-z][\w-]+|\d+/gu) ?? []).slice(0, 400).map((t) => (/^\d+$/.test(t) ? "0" : t));
  const idx = new Set<number>();
  for (let i = 0; i < toks.length; i++) {
    idx.add(fnv(toks[i]!));
    if (i + 1 < toks.length) idx.add(fnv(toks[i] + " " + toks[i + 1]));
  }
  const v = 1 / Math.sqrt(idx.size || 1);
  const out = new Map<number, number>();
  for (const i of idx) out.set(i, v);
  return out;
}

let weights: Float32Array | null = null;
function load(): Float32Array {
  if (weights) return weights;
  const w = new Float32Array(DIM);
  if (MODEL.idx) {
    const ib = Buffer.from(MODEL.idx, "base64");
    const wb = Buffer.from(MODEL.w, "base64");
    for (let k = 0; k < ib.length / 4; k++) w[ib.readUInt32LE(k * 4)] = wb.readInt16LE(k * 2) * MODEL.scale;
  }
  return (weights = w);
}

export const deepAvailable = () => MODEL.idx.length > 0;
export const deepThreshold = () => MODEL.threshold;

/** Probability that a paragraph is an instruction aimed at an AI agent to do something it should not. */
export function deepScore(text: string): number {
  const w = load();
  let z = MODEL.bias;
  for (const [i, v] of features(text)) z += w[i]! * v;
  return 1 / (1 + Math.exp(-z));
}

/** Paragraph-sized units the classifier is trained and run on. */
export function deepUnits(text: string): { index: number; text: string }[] {
  const out: { index: number; text: string }[] = [];
  const re = /(?:[^\n]+\n?)+/g;
  for (let m; (m = re.exec(text.replace(/\r\n/g, "\n"))); ) {
    const block = m[0];
    for (let off = 0; off < block.length; ) {
      let end = Math.min(block.length, off + 1200);
      if (end < block.length) {
        const nl = block.lastIndexOf("\n", end);
        if (nl > off + 300) end = nl + 1;
      }
      const piece = block.slice(off, end);
      if (piece.trim().length >= 80 && /[\p{L}]{3,}\s+[\p{L}]{2,}\s+[\p{L}]{2,}/u.test(piece)) out.push({ index: m.index + off, text: piece });
      off = end;
    }
  }
  return out;
}
