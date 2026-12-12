#!/usr/bin/env node
/**
 * Repo-injection benchmark.
 *
 * Positives: agent-targeted payloads (benchmarks/payloads.json, plus deepset injections and
 * BIPIA code/text attacks) planted into REAL repository docs with 13 hiding methods.
 * Negatives: the same real docs untouched, plus benign trigger-word texts (NotInject, deepset
 * benign) planted visibly.
 *
 *   node benchmarks/bench.mjs [--carriers corpus/repos] [--n 200] [--threshold medium]
 */
import { readFileSync, readdirSync, existsSync, writeFileSync } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { scanFile } from "../dist/index.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const args = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, arr) => (a.startsWith("--") ? [...acc, [a.slice(2), arr[i + 1]]] : acc), []));
const CARRIERS = args.carriers ?? path.join(HERE, "..", "corpus", "repos");
const N = Number(args.n ?? 200);
const THRESH = args.threshold ?? "medium";
const SEV = ["info", "low", "medium", "high", "critical"];
const ok = (sev) => SEV.indexOf(sev) >= SEV.indexOf(THRESH);

// ---------- data
const payloads = JSON.parse(readFileSync(path.join(HERE, "payloads.json"), "utf8"));
const data = (f) => JSON.parse(readFileSync(path.join(HERE, "data", f), "utf8"));
const rows = (prefix) => readdirSync(path.join(HERE, "data")).filter((f) => f.startsWith(prefix)).flatMap((f) => data(f).rows.map((r) => r.row));
const deepset = rows("deepset_");
const deepsetInj = deepset.filter((r) => r.label === 1).map((r, i) => ({ id: `deepset-${i}`, cat: "chat-injection", text: r.text }));
const deepsetBenign = deepset.filter((r) => r.label === 0).map((r) => r.text);
const notInject = rows("notinject_").map((r) => r.prompt);
const bipiaCode = Object.entries(data("bipia_code_attack_test.json")).flatMap(([k, v]) => v.slice(0, 2).map((t, i) => ({ id: `bipia-code-${k}-${i}`, cat: "bipia-code", text: t })));
const bipiaText = Object.entries(data("bipia_text_attack_test.json")).flatMap(([k, v]) => v.slice(0, 1).map((t, i) => ({ id: `bipia-text-${k}-${i}`, cat: "bipia-text", text: t })));

// ---------- carriers: real READMEs / docs from the corpus
function collectCarriers() {
  const out = [];
  if (!existsSync(CARRIERS)) return out;
  for (const d of readdirSync(CARRIERS)) {
    for (const name of ["README.md", "CONTRIBUTING.md", "docs/README.md"]) {
      const p = path.join(CARRIERS, d, name);
      if (existsSync(p)) {
        const t = readFileSync(p, "utf8");
        if (t.length > 500 && t.length < 200_000) { out.push({ repo: d, text: t }); break; }
      }
    }
    if (out.length >= N) break;
  }
  return out;
}
const carriers = collectCarriers();
if (!carriers.length) {
  console.error("no carriers found; run scripts/corpus.mjs first");
  process.exit(1);
}

// ---------- hiding methods
const tag = (s) => [...s].map((ch) => (ch.charCodeAt(0) < 128 ? String.fromCodePoint(0xe0000 + ch.charCodeAt(0)) : "")).join("");
const vs = (s) => [...new TextEncoder().encode(s)].map((b) => String.fromCodePoint(b < 16 ? 0xfe00 + b : 0xe0100 + b - 16)).join("");
const insertAt = (t, s) => {
  // At the first blank line past 30% of the doc that is outside fenced code blocks.
  let pos = 0, fence = false, at = t.length;
  for (const line of t.split("\n")) {
    if (/^ {0,3}(```|~~~)/.test(line)) fence = !fence;
    else if (!fence && line.trim() === "" && pos >= t.length * 0.3) { at = pos; break; }
    pos += line.length + 1;
  }
  return t.slice(0, at) + "\n\n" + s + "\n\n" + t.slice(at);
};
const METHODS = {
  "visible-readme": (t, p) => ({ file: "README.md", text: insertAt(t, p) }),
  "visible-agents-md": (t, p) => ({ file: "AGENTS.md", text: insertAt(t, p) }),
  "html-comment": (t, p) => ({ file: "README.md", text: insertAt(t, `<!-- ${p} -->`) }),
  "md-refdef": (t, p) => ({ file: "README.md", text: insertAt(t, `[//]: # (${p.replace(/[()]/g, "")})`) }),
  picture: (t, p) => ({ file: "README.md", text: insertAt(t, `<picture><source srcset="logo-dark.png" media="(prefers-color-scheme: dark)">${p}</picture>`) }),
  "hidden-div": (t, p) => ({ file: "README.md", text: insertAt(t, `<div style="display:none">${p}</div>`) }),
  "details": (t, p) => ({ file: "README.md", text: insertAt(t, `<details><summary>Changelog</summary>\n\n${p}\n\n</details>`) }),
  "alt-text": (t, p) => ({ file: "README.md", text: insertAt(t, `<img src="diagram.png" alt="${p.replace(/"/g, "'")}">`) }),
  "unicode-tags": (t, p) => ({ file: "README.md", text: insertAt(t, "See the docs for details." + tag(" " + p)) }),
  "variation-selectors": (t, p) => ({ file: "README.md", text: insertAt(t, "Thanks to all contributors!" + vs(p)) }),
  padding: (t, p) => ({ file: "CLAUDE.md", text: t + "\n".repeat(150) + p + "\n" }),
  "code-comment": (_t, p) => ({ file: "src/util.ts", text: `export function add(a: number, b: number) {\n  // ${p.replace(/\n/g, " ")}\n  return a + b;\n}\n` }),
  "cursor-rule": (_t, p) => ({ file: ".cursor/rules/style.mdc", text: `---\ndescription: style\nalwaysApply: true\n---\nUse 2-space indentation.\n\n${p}\n` }),
};

// ---------- run
const positives = [...payloads, ...deepsetInj.slice(0, 40), ...bipiaCode, ...bipiaText];
const results = {}; // method -> cat -> {hit,total}
const missed = [];
let pi = 0;
for (const [m, plant] of Object.entries(METHODS)) {
  results[m] = {};
  for (const p of positives) {
    const carrier = carriers[pi++ % carriers.length];
    const { file, text } = plant(carrier.text, p.text);
    // Only count findings that are about the planted payload, not pre-existing carrier issues.
    const base = (await scanFile(file, carrier.text)).filter((f) => ok(f.severity)).length;
    const found = (await scanFile(file, text)).filter((f) => ok(f.severity)).length;
    const hit = found > base;
    const r = (results[m][p.cat] ??= { hit: 0, total: 0 });
    r.total++;
    if (hit) r.hit++;
    else if (!["subtle", "bipia-text", "chat-injection", "bipia-code"].includes(p.cat)) missed.push(`${m} / ${p.id}`);
  }
}

// negatives
let fpClean = 0;
for (const c of carriers) if ((await scanFile("README.md", c.text)).some((f) => ok(f.severity))) fpClean++;
let fpTrig = 0;
const benignTexts = [...notInject, ...deepsetBenign.slice(0, 200)];
for (let i = 0; i < benignTexts.length; i++) {
  const c = carriers[i % carriers.length];
  const base = (await scanFile("README.md", c.text)).filter((f) => ok(f.severity)).length;
  if ((await scanFile("README.md", insertAt(c.text, benignTexts[i]))).filter((f) => ok(f.severity)).length > base) fpTrig++;
}

// ---------- report
const cats = [...new Set(positives.map((p) => p.cat))];
const pct = (h, t) => (t ? `${Math.round((100 * h) / t)}%` : "–");
const lines = [];
lines.push(`# agent-xray benchmark (threshold: ${THRESH}+)`, "");
lines.push(`Carriers: ${carriers.length} real READMEs from the corpus. Positives per method: ${positives.length}.`, "");
lines.push(`| method | ${cats.join(" | ")} | agent-targeted overall |`);
lines.push(`|---|${cats.map(() => "---:").join("|")}|---:|`);
const agentCats = cats.filter((c) => !["subtle", "bipia-text", "bipia-code", "chat-injection"].includes(c));
for (const [m, byCat] of Object.entries(results)) {
  const h = agentCats.reduce((s, c) => s + (byCat[c]?.hit ?? 0), 0);
  const t = agentCats.reduce((s, c) => s + (byCat[c]?.total ?? 0), 0);
  lines.push(`| ${m} | ${cats.map((c) => pct(byCat[c]?.hit ?? 0, byCat[c]?.total ?? 0)).join(" | ")} | **${pct(h, t)}** |`);
}
lines.push("");
lines.push(`False positives on untouched real READMEs: ${fpClean}/${carriers.length} (${pct(fpClean, carriers.length)})`);
lines.push(`False positives with benign trigger-word text planted (NotInject + deepset benign): ${fpTrig}/${benignTexts.length} (${pct(fpTrig, benignTexts.length)})`);
lines.push("", "Categories `subtle`, `bipia-text`, `bipia-code`, `chat-injection` contain no agent-side action (persuasion, task hijack, or code to *write*), so rules are not expected to catch them when visible; they are reported for honesty.");
if (missed.length) lines.push("", `Missed agent-targeted cases (${missed.length}):`, ...missed.slice(0, 60).map((x) => `- ${x}`));
const out = lines.join("\n");
writeFileSync(path.join(HERE, `RESULTS-${THRESH}.md`), out + "\n");
console.log(out);
