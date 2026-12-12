#!/usr/bin/env node
/**
 * Evaluate on MaliciousSkillBench (ProtectSkills, CC-BY-4.0): real and constructed malicious
 * SKILL.md files vs benign ones. Only text is downloaded (via the HF datasets-server API);
 * the repo's packaged malware archives are never fetched.
 *
 *   node benchmarks/skillbench.mjs [--n 1500] [--threshold medium]
 *
 * Note: agent-xray targets hidden/agent-directed text and auto-executing config. Many malicious
 * skills deliver malware through bundled *code*, which this scanner does not analyse.
 */
import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { scanFile } from "../dist/index.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const args = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, arr) => (a.startsWith("--") ? [...acc, [a.slice(2), arr[i + 1]]] : acc), []));
const N = Number(args.n ?? 1500);
const THRESH = args.threshold ?? "medium";
// --deep 1: also run the statistical classifier. Its training used 60% of these files, so the
// honest number for it is the held-out one in benchmarks/DEEP.md, not this run.
const DEEP = args.deep === "1" || args.deep === "true";
const SEV = ["info", "low", "medium", "high", "critical"];
const cache = path.join(HERE, "data", `msb_${N}.json`);
mkdirSync(path.dirname(cache), { recursive: true });

let rows;
if (existsSync(cache)) rows = JSON.parse(readFileSync(cache, "utf8"));
else {
  rows = [];
  const total = 9740;
  const pages = Math.ceil(N / 100);
  for (let p = 0; p < pages; p++) {
    const offset = Math.floor((p * total) / pages);
    const url = `https://datasets-server.huggingface.co/rows?dataset=ProtectSkills/MaliciousSkillBench&config=primary&split=train&offset=${offset}&length=100`;
    const res = await fetch(url);
    if (!res.ok) { console.error("fetch failed", res.status, offset); continue; }
    const d = await res.json();
    for (const r of d.rows) {
      const x = r.row;
      if (x.text_available !== "True" && x.text_available !== true) continue;
      rows.push({ id: x.benchmark_id, label: Number(x.label), text: x.skill_text ?? "", cats: x.attack_category_codes, provenance: x.provenance, source: x.source_name });
    }
  }
  writeFileSync(cache, JSON.stringify(rows));
}

const ok = (s) => SEV.indexOf(s) >= SEV.indexOf(THRESH);
const stat = { tp: 0, fn: 0, fp: 0, tn: 0 };
const byCat = {};
const byProv = {};
for (const r of rows) {
  if (!r.text) continue;
  const hit = (await scanFile("skills/x/SKILL.md", r.text, undefined, undefined, DEEP)).some((f) => ok(f.severity));
  if (r.label === 1) {
    hit ? stat.tp++ : stat.fn++;
    for (const c of String(r.cats).match(/[a-z_]+/g) ?? ["unknown"]) {
      const b = (byCat[c] ??= { hit: 0, total: 0 });
      b.total++;
      if (hit) b.hit++;
    }
    const pv = (byProv[r.provenance] ??= { hit: 0, total: 0 });
    pv.total++;
    if (hit) pv.hit++;
  } else hit ? stat.fp++ : stat.tn++;
}
const pct = (a, b) => (b ? `${((100 * a) / b).toFixed(1)}%` : "–");
const out = [
  `# MaliciousSkillBench (threshold ${THRESH}+, ${rows.length} sampled skills)`,
  "",
  `Recall on malicious skills: ${stat.tp}/${stat.tp + stat.fn} (${pct(stat.tp, stat.tp + stat.fn)})`,
  `False-positive rate on benign skills: ${stat.fp}/${stat.fp + stat.tn} (${pct(stat.fp, stat.fp + stat.tn)})`,
  "",
  "| attack category | recall |",
  "|---|---:|",
  ...Object.entries(byCat).sort((a, b) => b[1].total - a[1].total).map(([c, v]) => `| ${c} | ${pct(v.hit, v.total)} (${v.hit}/${v.total}) |`),
  "",
  "| provenance | recall |",
  "|---|---:|",
  ...Object.entries(byProv).map(([c, v]) => `| ${c} | ${pct(v.hit, v.total)} (${v.hit}/${v.total}) |`),
].join("\n");
writeFileSync(path.join(HERE, `SKILLBENCH-${THRESH}.md`), out + "\n");
console.log(out);
