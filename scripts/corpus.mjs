#!/usr/bin/env node
/**
 * Build a calibration corpus from popular GitHub repositories.
 * Downloads ONLY agent-loaded files (exec/instruction tier) and documentation, as text.
 * Nothing from the corpus is ever executed.
 *
 *   node scripts/corpus.mjs [--repos 1500] [--out corpus]
 *
 * Requires an authenticated `gh` CLI (uses the REST API for repo search and trees).
 */
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync, existsSync, readFileSync } from "node:fs";
import * as path from "node:path";
import { classify } from "../dist/index.js";

const args = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, arr) => (a.startsWith("--") ? [...acc, [a.slice(2), arr[i + 1]]] : acc), []));
const MAX_REPOS = Number(args.repos ?? 1500);
const OUT = args.out ?? "corpus";
const MAX_DOCS_PER_REPO = 12;
const MAX_FILE = 600_000;

const gh = (apiPath) => JSON.parse(execFileSync("gh", ["api", apiPath], { encoding: "utf8", maxBuffer: 256 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] }));

function searchRepos(q, limit) {
  const out = [];
  for (let page = 1; out.length < limit && page <= 10; page++) {
    const r = gh(`search/repositories?q=${encodeURIComponent(q)}&sort=stars&order=desc&per_page=100&page=${page}`);
    out.push(...r.items.map((i) => ({ full: i.full_name, stars: i.stargazers_count, branch: i.default_branch })));
    if (r.items.length < 100) break;
  }
  return out;
}

const listFile = path.join(OUT, "repos.json");
mkdirSync(OUT, { recursive: true });
let repos;
if (existsSync(listFile)) repos = JSON.parse(readFileSync(listFile, "utf8"));
else {
  const seen = new Map();
  for (const q of ["stars:>20000", "stars:5000..20000 pushed:>2026-06-01", "stars:1000..5000 pushed:>2026-09-01 topic:ai", "stars:1000..5000 pushed:>2026-09-01 topic:llm", "stars:1000..5000 pushed:>2026-10-01 topic:mcp", "stars:300..5000 pushed:>2026-10-01 topic:agents"]) {
    try {
      for (const r of searchRepos(q, 1000)) if (!seen.has(r.full)) seen.set(r.full, r);
    } catch (e) {
      console.error("search failed:", q, e.message);
    }
    if (seen.size >= MAX_REPOS) break;
  }
  repos = [...seen.values()].slice(0, MAX_REPOS);
  writeFileSync(listFile, JSON.stringify(repos, null, 1));
}
// Mix: newer AI/agent repos (later queries, more agent files) plus the biggest repos.
repos = [...repos.slice(-Math.ceil(MAX_REPOS * 0.6)), ...repos.slice(0, Math.floor(MAX_REPOS * 0.4))];
console.error(`repos: ${repos.length}`);

const DOC_PRIORITY = (p) => (/^(README|CONTRIBUTING|SECURITY|AGENTS|CLAUDE)/i.test(p) ? 0 : /^\.github\//.test(p) ? 1 : /^docs?\//i.test(p) ? 2 : 3);

async function fetchRaw(full, branch, p) {
  const url = `https://raw.githubusercontent.com/${full}/${encodeURIComponent(branch)}/${p.split("/").map(encodeURIComponent).join("/")}`;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const res = await fetch(url);
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(String(res.status));
      return Buffer.from(await res.arrayBuffer());
    } catch {
      await new Promise((r) => setTimeout(r, 500 * (attempt + 1)));
    }
  }
  return null;
}

let done = 0;
let files = 0;
async function processRepo(repo) {
  const dir = path.join(OUT, "repos", repo.full.replace("/", "__"));
  if (existsSync(path.join(dir, ".done"))) { done++; return; }
  let tree;
  try {
    tree = gh(`repos/${repo.full}/git/trees/${encodeURIComponent(repo.branch)}?recursive=1`).tree;
  } catch {
    done++;
    return;
  }
  const blobs = tree.filter((t) => t.type === "blob" && (t.size ?? 0) <= MAX_FILE);
  const agent = blobs.filter((t) => ["exec", "instruction"].includes(classify(t.path).tier)).slice(0, 200);
  const docs = blobs
    .filter((t) => classify(t.path).tier === "doc" && /\.(md|mdx|markdown|mdc|rst|txt|html?)$/i.test(t.path) && !/(^|\/)(node_modules|vendor|third_party)\//.test(t.path))
    .sort((a, b) => DOC_PRIORITY(a.path) - DOC_PRIORITY(b.path) || a.path.length - b.path.length)
    .slice(0, MAX_DOCS_PER_REPO);
  const symlinks = tree.filter((t) => t.mode === "120000").map((t) => t.path);
  const want = [...agent, ...docs];
  await Promise.all(
    want.map(async (t) => {
      const buf = await fetchRaw(repo.full, repo.branch, t.path);
      if (!buf) return;
      const p = path.join(dir, ...t.path.split("/"));
      mkdirSync(path.dirname(p), { recursive: true });
      writeFileSync(p, buf);
      files++;
    }),
  );
  mkdirSync(dir, { recursive: true });
  writeFileSync(path.join(dir, ".done"), JSON.stringify({ ...repo, agentFiles: agent.length, docs: docs.length, symlinks }));
  done++;
  if (done % 25 === 0) console.error(`${done}/${repos.length} repos, ${files} files`);
}

const CONC = 16;
for (let i = 0; i < repos.length; i += CONC) await Promise.all(repos.slice(i, i + CONC).map(processRepo));
console.error(`done: ${done} repos, ${files} files`);
