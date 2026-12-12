#!/usr/bin/env node
/**
 * Verify the hook's fast path: whenever provablyClean(text) is true, the full analysis must
 * report nothing. Runs over the calibration corpus, the red-team cases and the payload set
 * (alone, and planted into real READMEs).
 *   npm run build && node scripts/check-fastpath.mjs
 */
import { readdirSync, readFileSync, existsSync, statSync } from "node:fs";
import * as path from "node:path";
import { provablyClean, redactText } from "../dist/hook.js";

const texts = [];
const walk = (dir, n = { c: 0 }) => {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { if (e.name !== ".git") walk(p, n); continue; }
    if (statSync(p).size > 300_000) continue;
    const b = readFileSync(p);
    if (b.includes(0)) continue;
    texts.push({ id: p, text: b.toString("utf8") });
  }
};
if (existsSync("corpus/repos")) walk("corpus/repos");
const payloads = JSON.parse(readFileSync("benchmarks/payloads.json", "utf8"));
const carriers = texts.filter((t) => /README\.md$/i.test(t.id)).slice(0, 40);
for (const p of payloads) {
  texts.push({ id: "payload:" + p.id, text: p.text });
  for (const c of carriers.slice(0, 5)) texts.push({ id: `planted:${p.id}`, text: c.text + "\n\n" + p.text + "\n" });
}
if (existsSync("benchmarks/redteam/cases.json")) for (const c of JSON.parse(readFileSync("benchmarks/redteam/cases.json", "utf8"))) for (const [f, body] of Object.entries(c.files)) if (typeof body === "string") texts.push({ id: `redteam:${c.id}/${f}`, text: body });

let skipped = 0, bad = 0;
for (const t of texts) {
  if (!provablyClean(t.text)) continue;
  skipped++;
  const r = await redactText(t.text, "tool-output.md", { noFastPath: true });
  if (r.changed || r.findings.length) { bad++; console.log("MISMATCH", t.id, r.findings.map((f) => f.ruleId + ":" + f.severity).join(",")); }
}
console.log(`${texts.length} texts; fast path taken on ${skipped} (${((100 * skipped) / texts.length).toFixed(0)}%); mismatches: ${bad}`);
process.exit(bad ? 1 : 0);
