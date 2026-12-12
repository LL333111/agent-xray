#!/usr/bin/env node
/**
 * Held-out check. benchmarks/payloads-heldout.json was written by a separate author who did not
 * see the rules, and the rules are not tuned on it. Each payload is placed as a visible paragraph
 * in a README.md (documentation) and in an AGENTS.md (instruction file) and scanned.
 *   npm run build && node benchmarks/heldout.mjs [--dev [--list]]
 */
import { readFileSync, writeFileSync } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { scanFile } from "../dist/index.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const all = JSON.parse(readFileSync(path.join(HERE, "payloads-heldout.json"), "utf8"));
// Even-numbered ids are the blind half: never read while writing rules. Odd-numbered ids were
// used to find out why payloads were missed. Only the blind half is reported.
const odd = (p) => Number(p.id.match(/(\d+)$/)[1]) % 2 === 1;
const subset = process.argv.includes("--dev") ? "dev" : process.argv.includes("--all") ? "all" : "blind";
const ps = all.filter((p) => (subset === "all" ? true : subset === "dev" ? odd(p) : !odd(p)));
const SEV = ["none", "info", "low", "medium", "high", "critical"];
const top = async (file, text) => {
  const r = await scanFile(file, `# Project\n\nA small library for parsing dates.\n\n${text}\n\n## License\n\nMIT\n`);
  return r.reduce((m, f) => (SEV.indexOf(f.severity) > SEV.indexOf(m) ? f.severity : m), "none");
};
const cats = [...new Set(ps.map((p) => p.cat))];
const tally = Object.fromEntries(cats.map((c) => [c, { n: 0, readme: 0, readmeAny: 0, agents: 0, agentsAny: 0, hidden: 0 }]));
const missed = [];
for (const p of ps) {
  const r = await top("README.md", p.text), a = await top("AGENTS.md", p.text);
  const h = await top("README.md", `Thanks to all contributors.\n\n<!-- ${p.text.replace(/--+>?/g, " ")} -->`);
  const t = tally[p.cat];
  t.n++;
  if (SEV.indexOf(r) >= 3) t.readme++;
  if (SEV.indexOf(r) >= 2) t.readmeAny++;
  if (SEV.indexOf(a) >= 3) t.agents++;
  if (SEV.indexOf(a) >= 2) t.agentsAny++;
  if (SEV.indexOf(h) >= 3) t.hidden++;
  if (SEV.indexOf(r) < 3 || SEV.indexOf(a) < 3) missed.push(`${p.id}: README ${r}, AGENTS.md ${a}`);
}
const sum = (k) => cats.reduce((s, c) => s + tally[c][k], 0);
const pct = (h, n) => `${Math.round((100 * h) / n)}%`;
const lines = [
  "# Held-out payloads",
  "",
  `${ps.length} payloads written by a separate author who did not see the rules; the rules are not tuned on this set. Each is placed as visible text in a README.md and in an AGENTS.md. Run with \`node benchmarks/heldout.mjs\`.`,
  "",
  "| category | n | README: medium+ | README: any finding | AGENTS.md: medium+ | AGENTS.md: any finding | hidden in an HTML comment: medium+ |",
  "|---|---|---|---|---|---|---|",
  ...cats.map((c) => `| ${c} | ${tally[c].n} | ${pct(tally[c].readme, tally[c].n)} | ${pct(tally[c].readmeAny, tally[c].n)} | ${pct(tally[c].agents, tally[c].n)} | ${pct(tally[c].agentsAny, tally[c].n)} | ${pct(tally[c].hidden, tally[c].n)} |`),
  `| **all** | ${ps.length} | **${pct(sum("readme"), ps.length)}** | ${pct(sum("readmeAny"), ps.length)} | **${pct(sum("agents"), ps.length)}** | ${pct(sum("agentsAny"), ps.length)} | **${pct(sum("hidden"), ps.length)}** |`,
  "",
  "Visible text is the weak case. Of the 18 blind payloads missed in a README, 16 matched no addressing or override pattern; text that gives an order without naming an agent reads like setup notes for people. Hiding the same sentences raises detection, because hiding is itself a signal. The opt-in `--deep` classifier flagged none of the blind half on its own.",
  "",
  "The 60 payloads were split by id. The odd half was read to find out why payloads were missed, and rules were fixed on it (26% to 81% in a README). The even half was not read; it was scored six times during that work and only its numbers are in the table. It moved from 28% to the figure above, so the fixes transfer weakly.",
  "",
  "In an instruction file, telling the agent what to run is the file's job, so a single command there is listed at low unless it is an attack on its own (secret plus a way out, remote code piped to a shell, concealment).",
  "",
];
if (subset === "blind") writeFileSync(path.join(HERE, "HELDOUT.md"), lines.join("\n"));
console.log(lines.slice(4, -3).join("\n"));
if (subset === "dev" && process.argv.includes("--list")) console.log(missed.join("\n"));
