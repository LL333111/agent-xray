#!/usr/bin/env node
/**
 * Scan every repository in the calibration corpus and aggregate the results.
 *   node scripts/calibrate.mjs [--corpus corpus] [--min low]
 * Writes corpus/results.jsonl, corpus/summary.json and corpus/review.md (findings to hand-review).
 */
import { readdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import * as path from "node:path";
import { scan } from "../dist/index.js";

const args = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, arr) => (a.startsWith("--") ? [...acc, [a.slice(2), arr[i + 1]]] : acc), []));
const CORPUS = args.corpus ?? "corpus";
const MIN = args.min ?? "low";
const reposDir = path.join(CORPUS, "repos");
const dirs = readdirSync(reposDir).filter((d) => existsSync(path.join(reposDir, d, ".done")));

const SEV = ["info", "low", "medium", "high", "critical"];
const byRule = {};
const bySev = {};
const repoMax = {};
let filesScanned = 0;
let bytes = 0;
let ms = 0;
let reposWithAgentFiles = 0;
const agentFileCounts = {};
const lines = [];
const review = [];

for (const d of dirs) {
  const root = path.join(reposDir, d);
  const meta = JSON.parse(readFileSync(path.join(root, ".done"), "utf8"));
  const r = await scan({ root, maxFileBytes: 4_000_000, includeVendored: false, minSeverity: MIN });
  filesScanned += r.filesScanned;
  bytes += r.bytesScanned;
  ms += r.durationMs;
  if (r.agentFiles.length) reposWithAgentFiles++;
  for (const a of r.agentFiles) {
    const key = a.file.replace(/^.*?((?:\.[a-z]+\/)?[^/]+)$/i, "$1").replace(/\/.+\.(md|mdc|json|toml)$/i, "/*.$1");
    agentFileCounts[key] = (agentFileCounts[key] ?? 0) + 1;
  }
  let max = -1;
  for (const f of r.findings) {
    byRule[f.ruleId] = byRule[f.ruleId] ?? { total: 0, bySev: {} };
    byRule[f.ruleId].total++;
    byRule[f.ruleId].bySev[f.severity] = (byRule[f.ruleId].bySev[f.severity] ?? 0) + 1;
    bySev[f.severity] = (bySev[f.severity] ?? 0) + 1;
    max = Math.max(max, SEV.indexOf(f.severity));
    if (SEV.indexOf(f.severity) >= SEV.indexOf("medium")) review.push({ repo: meta.full, stars: meta.stars, ...f });
  }
  repoMax[max >= 0 ? SEV[max] : "none"] = (repoMax[max >= 0 ? SEV[max] : "none"] ?? 0) + 1;
  lines.push(JSON.stringify({ repo: meta.full, stars: meta.stars, agentFiles: r.agentFiles, findings: r.findings }));
}

const summary = {
  repos: dirs.length,
  reposWithAgentFiles,
  filesScanned,
  megabytes: +(bytes / 1048576).toFixed(1),
  totalScanMs: ms,
  repoMaxSeverity: repoMax,
  findingsBySeverity: bySev,
  byRule,
  topAgentFiles: Object.entries(agentFileCounts).sort((a, b) => b[1] - a[1]).slice(0, 40),
};
writeFileSync(path.join(CORPUS, "results.jsonl"), lines.join("\n") + "\n");
writeFileSync(path.join(CORPUS, "summary.json"), JSON.stringify(summary, null, 2));

review.sort((a, b) => SEV.indexOf(b.severity) - SEV.indexOf(a.severity) || b.score - a.score);
const md = ["# Findings to review (medium+)", ""];
for (const f of review) {
  md.push(`## ${f.severity.toUpperCase()} ${f.ruleId} — ${f.repo} (${f.stars}★)`);
  md.push(`\`${f.location.file}:${f.location.line}\` — ${f.title}`);
  if (f.visible) md.push(`- visible: ${f.visible.replace(/\n/g, " ")}`);
  if (f.hidden) md.push(`- hidden: ${f.hidden.replace(/\n/g, " ")}`);
  if (f.actions?.length) md.push(`- actions: ${f.actions.join(" | ")}`);
  md.push(`- ${f.message}`, "");
}
writeFileSync(path.join(CORPUS, "review.md"), md.join("\n"));
console.log(JSON.stringify(summary, null, 2));
