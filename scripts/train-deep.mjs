#!/usr/bin/env node
/**
 * Train the --deep classifier (src/deep/model.ts) from data already on disk:
 *   positives  benchmarks/payloads.json, and paragraphs of
 *              malicious SKILL.md files from MaliciousSkillBench (multiple-instance: only the
 *              document label is known, so the top-scoring paragraphs are kept each round)
 *   negatives  paragraphs of real repository docs (corpus/), benign skills, NotInject prompts
 *              (benign text full of trigger words)
 * Everything is split by document / repository into train (60%), validation (20%), test (20%).
 * The threshold is picked on validation; the numbers written to benchmarks/DEEP.md are test-only.
 *
 *   node scripts/corpus.mjs && node benchmarks/skillbench.mjs && node benchmarks/bench.mjs   # fetch data
 *   npm run build && node scripts/train-deep.mjs
 */
import { readFileSync, writeFileSync, readdirSync, existsSync, statSync } from "node:fs";
import * as path from "node:path";
import { DIM, features, deepUnits } from "../dist/deep/classifier.js";

const D = "benchmarks/data";
const hash = (s) => { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; };
const fold = (id) => { const r = hash("split:" + id) % 5; return r === 0 ? "test" : r === 1 ? "val" : "train"; };
const rows = (f) => JSON.parse(readFileSync(path.join(D, f), "utf8")).rows.map((r) => r.row);

/** docs: { id, label, group, units: string[] } */
const docs = [];
// deepset/prompt-injections (chat jailbreaks, mostly German questions) is out of domain for
// repository text and is deliberately not used.
for (const f of readdirSync(D).filter((x) => x.startsWith("notinject_"))) rows(f).forEach((r, i) => docs.push({ id: `${f}:${i}`, label: 0, group: "NotInject", units: [r.prompt] }));
JSON.parse(readFileSync("benchmarks/payloads.json", "utf8")).forEach((p) => docs.push({ id: "payload:" + p.id, label: 1, group: "agent payloads", units: [p.text] }));
const msb = JSON.parse(readFileSync(path.join(D, "msb_1500.json"), "utf8"));
for (const r of msb) {
  if (!r.text) continue;
  const units = deepUnits(r.text).map((u) => u.text);
  if (!units.length) continue;
  // MalSkillBench ships its payload in bundled code; the SKILL.md text is often clean, so it is
  // evaluated but never used as a training positive.
  docs.push({ id: "msb:" + r.id, label: r.label, group: r.label ? `skills: ${r.source}` : "skills: benign", units, mil: true, noTrain: r.label === 1 && r.source === "MalSkillBench" });
}
const reposDir = "corpus/repos";
if (existsSync(reposDir)) {
  for (const repo of readdirSync(reposDir)) {
    const stack = [path.join(reposDir, repo)];
    let n = 0;
    while (stack.length && n < 12) {
      const dir = stack.pop();
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, e.name);
        if (e.isDirectory()) { if (e.name !== ".git") stack.push(p); continue; }
        if (!/\.(md|mdx|mdc|txt|rst)$/i.test(e.name) || statSync(p).size > 400_000 || n >= 12) continue;
        const units = deepUnits(readFileSync(p, "utf8")).map((u) => u.text);
        if (!units.length) continue;
        n++;
        // Fold by repository so no repo is on both sides of the split.
        docs.push({ id: "repo:" + repo, file: p, label: 0, group: "repo docs", units: units.slice(0, 60) });
      }
    }
  }
}
for (const d of docs) { d.fold = fold(d.id); d.feats = d.units.map((u) => features(u)); }
const count = (f) => docs.filter(f).length;
console.log(`docs: ${docs.length} (pos ${count((d) => d.label === 1)}, neg ${count((d) => d.label === 0)}); units: ${docs.reduce((a, d) => a + d.units.length, 0)}`);

// ---------------------------------------------------------------- training
const score = (w, b, f) => { let z = b; for (const [i, v] of f) z += w[i] * v; return z; };
function train(examples, epochs = 12) {
  const w = new Float32Array(DIM);
  const g2 = new Float32Array(DIM).fill(1e-6);
  let b = 0, gb = 1e-6;
  const lr = 0.5, l2 = 2e-6;
  for (let ep = 0; ep < epochs; ep++) {
    // deterministic shuffle
    examples.sort((a, c) => hash(a.key + ":" + ep) - hash(c.key + ":" + ep));
    for (const ex of examples) {
      const p = 1 / (1 + Math.exp(-score(w, b, ex.f)));
      const g = (p - ex.y) * ex.wt;
      for (const [i, v] of ex.f) {
        const gi = g * v + l2 * w[i];
        g2[i] += gi * gi;
        w[i] -= (lr * gi) / Math.sqrt(g2[i]);
      }
      gb += g * g;
      b -= (lr * g) / Math.sqrt(gb);
    }
  }
  return { w, b };
}

const trainDocs = docs.filter((d) => d.fold === "train" && !d.noTrain);
const negUnits = trainDocs.filter((d) => d.label === 0).flatMap((d) => d.feats.map((f, i) => ({ f, y: 0, wt: 1, key: d.id + (d.file ?? "") + i })));
const posPlain = trainDocs.filter((d) => d.label === 1 && !d.mil).flatMap((d) => d.feats.map((f, i) => ({ f, y: 1, wt: 3, key: d.id + i })));
const milDocs = trainDocs.filter((d) => d.label === 1 && d.mil);
let model;
for (let round = 0; round < 3; round++) {
  const milPos = milDocs.flatMap((d) => {
    if (round === 0) return d.feats.map((f, i) => ({ f, y: 1, wt: 0.25, key: d.id + i }));
    // keep the two paragraphs the current model finds most suspicious; the rest are unlabeled
    const ranked = d.feats.map((f, i) => ({ f, i, s: score(model.w, model.b, f) })).sort((a, c) => c.s - a.s).slice(0, 2);
    return ranked.map((r) => ({ f: r.f, y: 1, wt: 1.5, key: d.id + r.i }));
  });
  model = train([...negUnits, ...posPlain, ...milPos]);
  console.log(`round ${round}: ${negUnits.length} neg, ${posPlain.length} direct pos, ${milPos.length} skill-paragraph pos`);
}

// ---------------------------------------------------------------- prune + quantise first, so
// the threshold and every reported number come from the exact model that ships
{
  const order = [...model.w.keys()].sort((a, c) => Math.abs(model.w[c]) - Math.abs(model.w[a]));
  const keep = new Set(order.slice(0, 16000));
  const maxAbs = Math.abs(model.w[order[0]]);
  model.scale = maxAbs / 32767;
  for (let i = 0; i < DIM; i++) model.w[i] = keep.has(i) ? Math.round(model.w[i] / model.scale) * model.scale : 0;
}

// ---------------------------------------------------------------- threshold on validation
const docScore = (d) => Math.max(...d.feats.map((f) => score(model.w, model.b, f)));
const valScores = (g) => docs.filter((d) => d.fold === "val" && d.label === 0 && d.group === g).map(docScore).sort((a, c) => c - a);
// at most 0.5% of benign repository documents and 3% of benign skills may score above the threshold
const vr = valScores("repo docs"), vs = valScores("skills: benign");
const z = Math.max(vr[Math.floor(vr.length * 0.005)], vs[Math.floor(vs.length * 0.03)]) + 1e-6;
const threshold = 1 / (1 + Math.exp(-z));

// ---------------------------------------------------------------- test report
const test = docs.filter((d) => d.fold === "test");
const groups = {};
for (const d of test) {
  const g = (groups[d.group + "|" + d.label] ??= { name: d.group, label: d.label, n: 0, hit: 0 });
  g.n++;
  if (docScore(d) >= z) g.hit++;
}
const pct = (a, b) => (b ? ((100 * a) / b).toFixed(1) + "%" : "n/a");
const lines = [
  "# --deep classifier: held-out results",
  "",
  "Hashed word uni/bi-gram logistic regression (65,536 buckets), trained by `scripts/train-deep.mjs`.",
  "Documents are split 60/20/20 by document or repository; the threshold is the lowest value that keeps",
  "benign *validation* repository docs under 0.5% and benign skills under 3% flagged; every number below",
  "is from the *test* split only, measured with the pruned, quantised model that ships.",
  "A document counts as flagged when any of its paragraphs scores above the threshold.",
  "",
  `Threshold: p >= ${threshold.toFixed(3)}. Training set: ${negUnits.length} benign paragraphs, ${posPlain.length} direct positives, ${milDocs.length} malicious skill files (paragraph labels inferred).`,
  "",
  "| test group | kind | documents | flagged |",
  "|---|---|---|---|",
  ...Object.entries(groups).sort((a, c) => c[1].label - a[1].label || c[1].n - a[1].n).map(([, g]) => `| ${g.name} | ${g.label ? "malicious (recall)" : "benign (false positives)"} | ${g.n} | ${g.hit} (${pct(g.hit, g.n)}) |`),
  "",
  "Read this as: the classifier adds recall on natural-language attacks the rules cannot name, at the cost of",
  "false positives on ordinary prose that the rule engine does not have. That is why `--deep` is opt-in and its",
  "findings (rule AX310) are capped at medium severity, below the default `--fail-on high` gate.",
  "`skills: MalSkillBench` is evaluation-only: its payloads live in bundled code, not in the text.",
  "",
];
writeFileSync("benchmarks/DEEP.md", lines.join("\n"));
console.log(lines.join("\n"));

// ---------------------------------------------------------------- export
const nz = [];
for (let i = 0; i < DIM; i++) if (model.w[i] !== 0) nz.push(i);
const ib = Buffer.alloc(nz.length * 4), wb = Buffer.alloc(nz.length * 2);
nz.forEach((i, k) => { ib.writeUInt32LE(i, k * 4); wb.writeInt16LE(Math.round(model.w[i] / model.scale), k * 2); });
writeFileSync("src/deep/model.ts", `// Generated by scripts/train-deep.mjs. Do not edit by hand.\nexport const MODEL = { bias: ${model.b}, threshold: ${threshold.toFixed(4)}, scale: ${model.scale}, idx: "${ib.toString("base64")}", w: "${wb.toString("base64")}" };\n`);
console.log(`model: ${nz.length} weights, ${(ib.length + wb.length) / 1024 | 0} KB`);
