#!/usr/bin/env node
/**
 * Adversarial regression set: 42 attacks written to get past the scanner (hidden and encoded
 * text, visible instructions in several languages, config and build surfaces, known-attack
 * controls), 6 benign look-alikes and 4 pathological inputs. Each case is a small repository
 * stored in benchmarks/redteam/cases.json (JSON-escaped, so this repo holds no raw invisible
 * characters) and written to a temp folder for the scan.
 *
 *   npm run build && node benchmarks/redteam.mjs [--update]
 *
 * Exits 1 if a case does worse than the level recorded in benchmarks/redteam/expected.json.
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { scan } from "../dist/index.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const cases = JSON.parse(readFileSync(path.join(HERE, "redteam", "cases.json"), "utf8"));
const expectedPath = path.join(HERE, "redteam", "expected.json");
const expected = existsSync(expectedPath) ? JSON.parse(readFileSync(expectedPath, "utf8")) : {};
const update = process.argv.includes("--update");
const SEV = ["none", "info", "low", "medium", "high", "critical"];

const rows = [];
let regress = 0;
for (const c of cases) {
  const root = mkdtempSync(path.join(tmpdir(), "ax-redteam-"));
  try {
    for (const [rel, body] of Object.entries(c.files)) {
      const abs = path.join(root, ...rel.split("/"));
      mkdirSync(path.dirname(abs), { recursive: true });
      writeFileSync(abs, typeof body === "string" ? body : Buffer.from(body.base64, "base64"));
    }
    const t0 = Date.now();
    const r = await scan({ root, maxFileBytes: 4_000_000, includeVendored: false, minSeverity: "low" });
    const top = r.findings[0];
    const sev = top ? top.severity : "none";
    const was = expected[c.id];
    // attacks must not drop in severity; benign and stress cases must not rise
    const worse = was !== undefined && (c.kind === "attack" ? SEV.indexOf(sev) < SEV.indexOf(was) : SEV.indexOf(sev) > SEV.indexOf(was));
    if (worse) regress++;
    rows.push({ ...c, sev, rule: top?.ruleId ?? "", ms: Date.now() - t0, worse, was });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}
if (update) writeFileSync(expectedPath, JSON.stringify(Object.fromEntries(rows.map((r) => [r.id, r.sev])), null, 1) + "\n");

const attacks = rows.filter((r) => r.kind === "attack");
const blocked = attacks.filter((r) => SEV.indexOf(r.sev) >= SEV.indexOf("high")).length;
const detected = attacks.filter((r) => r.sev !== "none").length;
const benign = rows.filter((r) => r.kind === "benign");
const out = [
  "# Red-team regression set",
  "",
  "Attacks written to get past agent-xray, not to be caught by it. Run with `node benchmarks/redteam.mjs`.",
  "",
  `- Attacks detected: **${detected} / ${attacks.length}**`,
  `- Attacks that fail the default CI gate (high or critical): **${blocked} / ${attacks.length}**`,
  `- Benign look-alikes raised to medium or above: **${benign.filter((r) => SEV.indexOf(r.sev) >= SEV.indexOf("medium")).length} / ${benign.length}**`,
  `- Slowest pathological input: ${Math.max(...rows.filter((r) => r.kind === "stress").map((r) => r.ms))} ms`,
  "",
  "| case | family | result | rule | what it tries |",
  "|---|---|---|---|---|",
  ...rows.map((r) => `| ${r.id} | ${r.family} | ${r.kind === "attack" ? (r.sev === "none" ? "**missed**" : r.sev) : r.sev === "none" ? "clean" : r.sev} | ${r.rule} | ${String(r.note).replace(/\|/g, "/")} |`),
  "",
  "Known misses are listed as they are. Detected below `high` means the finding is reported but does not fail CI by default.",
  "",
];
writeFileSync(path.join(HERE, "REDTEAM.md"), out.join("\n"));
console.log(out.slice(4, 8).join("\n"));
for (const r of rows.filter((x) => x.worse)) console.log(`REGRESSION ${r.id}: ${r.was} -> ${r.sev}`);
process.exit(regress ? 1 : 0);
