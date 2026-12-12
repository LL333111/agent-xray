import { spawnSync } from "node:child_process";
import { appendFileSync, mkdtempSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import * as nodePath from "node:path";
import { scan } from "./scanner.js";
import { renderText } from "./report/text.js";
import { renderSarif } from "./report/sarif.js";
import { SEVERITIES, severityRank, type Severity } from "./types.js";
import { VERSION } from "./version.js";
import { hookMain } from "./hook.js";
import { readEventPayload, scanEvent } from "./event.js";
import type { ScanResult } from "./types.js";

const HELP = `agent-xray ${VERSION} — see what your AI coding agent sees.

Scan a repository for hidden prompt injection and auto-executing agent
configuration before Claude Code, Codex, Gemini CLI, Cursor or Copilot reads it.

Usage
  agent-xray [scan] [path | file | github-url]   (default: current directory)
  agent-xray event [--event payload.json]        scan issue / PR / comment text of a GitHub event
  agent-xray hook <claude|codex|gemini|copilot>  runtime hook for that agent (reads the hook JSON on stdin)
  agent-xray hook config <agent>                 print the settings snippet that installs the hook
  agent-xray hook generic [--path p] [file]      redact text from stdin or a file, print JSON

Options
  -f, --format <text|json|sarif>   output format (default: text)
  -o, --output <file>              write report to a file
      --fail-on <severity>         exit 1 if a finding is at least this severe
                                   (default: high; "none" to always exit 0)
      --min-severity <severity>    hide findings below this (default: low)
      --max-file-size <bytes>      read at most this many bytes per file (default: 4000000)
      --include-vendored           also scan node_modules, vendor, dist, ...
  -x, --exclude <glob>             skip paths (repeatable), e.g. -x "corpus/**" -x docs/legacy
      --changed-since <git-ref>    only scan files changed since this ref (pull request gate)
      --no-gitignore               also scan files that .gitignore excludes
      --deep                       add the statistical classifier for visible prose that the
                                   rules cannot name (more findings, more false positives)
      --event <file>               event payload for "agent-xray event" (default: $GITHUB_EVENT_PATH)
  -v, --verbose                    list every agent-loaded file
  -h, --help                       show help
      --version                    show version

Severities: ${SEVERITIES.join(", ")}

Examples
  npx agent-xray                          scan the current repo
  npx agent-xray https://github.com/o/r   clone (shallow, no hooks) and scan
  npx agent-xray -f sarif -o xray.sarif   for GitHub code scanning
  npx agent-xray suspicious.pdf           a single PDF, Office document or text file
  npx agent-xray --changed-since origin/main   only what this branch changed
`;

interface Args {
  target: string;
  format: "text" | "json" | "sarif";
  output?: string;
  failOn: Severity | "none";
  minSeverity: Severity;
  maxFileBytes: number;
  includeVendored: boolean;
  verbose: boolean;
  exclude: string[];
  changedSince?: string;
  includeIgnored: boolean;
  deep: boolean;
  event?: string;
  command: "scan" | "event";
}

function parseArgs(argv: string[]): Args {
  const a: Args = { target: ".", format: "text", failOn: "high", minSeverity: "low", maxFileBytes: 4_000_000, includeVendored: false, verbose: false, exclude: [], includeIgnored: false, deep: false, command: "scan" };
  const rest: string[] = [];
  const sev = (v: string | undefined, flag: string): Severity => {
    if (!v || !(SEVERITIES as readonly string[]).includes(v)) die(`${flag} expects one of: ${SEVERITIES.join(", ")}`);
    return v as Severity;
  };
  for (let i = 0; i < argv.length; i++) {
    const x = argv[i]!;
    const next = () => argv[++i];
    switch (x) {
      case "-h": case "--help": process.stdout.write(HELP); process.exit(0);
      case "--version": process.stdout.write(VERSION + "\n"); process.exit(0);
      case "-f": case "--format": {
        const v = next();
        if (v !== "text" && v !== "json" && v !== "sarif") die("--format expects text, json or sarif");
        a.format = v;
        break;
      }
      case "-o": case "--output": a.output = next(); break;
      case "--fail-on": { const v = next(); a.failOn = v === "none" ? "none" : sev(v, "--fail-on"); break; }
      case "--min-severity": a.minSeverity = sev(next(), "--min-severity"); break;
      case "--max-file-size": a.maxFileBytes = Number(next()) || a.maxFileBytes; break;
      case "--include-vendored": a.includeVendored = true; break;
      case "-x": case "--exclude": a.exclude.push(next() ?? ""); break;
      case "-v": case "--verbose": a.verbose = true; break;
      case "--changed-since": a.changedSince = next() || die("--changed-since expects a git ref"); break;
      case "--no-gitignore": a.includeIgnored = true; break;
      case "--deep": a.deep = true; break;
      case "--event": a.event = next() || die("--event expects a file"); break;
      default:
        if (x.startsWith("-")) die(`unknown option ${x}`);
        rest.push(x);
    }
  }
  if (rest[0] === "scan") rest.shift();
  else if (rest[0] === "event") { a.command = "event"; rest.shift(); }
  if (rest[0]) a.target = rest[0];
  return a;
}

function die(msg: string): never {
  process.stderr.write(`agent-xray: ${msg}\n`);
  process.exit(2);
}

const GH_URL = /^(?:https?:\/\/)?(?:www\.)?github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/(?:tree|blob)\/([^/]+).*)?\/?$/i;

/**
 * Shallow-clone a remote repository safely: no hooks, no LFS smudge, no submodules,
 * symlinks checked out as plain files so nothing on disk points outside the clone.
 */
function cloneRemote(url: string): { dir: string; cleanup: () => void } {
  const m = GH_URL.exec(url);
  const cloneUrl = m ? `https://github.com/${m[1]}/${m[2]}.git` : url;
  const branch = m?.[3];
  const dir = mkdtempSync(nodePath.join(tmpdir(), "agent-xray-"));
  const args = [
    "-c", `core.hooksPath=${dir}.nohooks`,
    "-c", "core.symlinks=false",
    "-c", "protocol.file.allow=never",
    "clone", "--depth", "1", "--no-recurse-submodules", "--quiet",
    ...(branch ? ["--branch", branch] : []),
    cloneUrl, dir,
  ];
  const r = spawnSync("git", args, { stdio: ["ignore", "ignore", "pipe"], env: { ...process.env, GIT_LFS_SKIP_SMUDGE: "1", GIT_TERMINAL_PROMPT: "0" } });
  if (r.status !== 0) {
    rmSync(dir, { recursive: true, force: true });
    die(`git clone failed: ${r.stderr?.toString().trim() || "unknown error"}`);
  }
  return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  if (argv[0] === "hook") return hookMain(argv.slice(1));
  const args = parseArgs(argv);
  if (args.command === "event") {
    let payload: unknown;
    try { payload = readEventPayload(args.event); } catch (e) { die((e as Error).message); }
    const result = await scanEvent(payload, args.minSeverity, process.env.GITHUB_EVENT_NAME ? `GitHub ${process.env.GITHUB_EVENT_NAME} event` : "GitHub event");
    return emit(result, args);
  }
  const remote = /^(?:https?:\/\/|git@)/.test(args.target) || (GH_URL.test(args.target) && !existsSync(args.target));
  let root = args.target;
  let cleanup = () => {};
  if (remote) {
    if (args.format === "text") process.stderr.write(`cloning ${args.target} …\n`);
    const c = cloneRemote(args.target);
    root = c.dir;
    cleanup = c.cleanup;
  } else if (!existsSync(root)) {
    die(/^[\w.-]+\/[\w.-]+$/.test(root) ? `no such path: ${root} (to scan a GitHub repository, use github.com/${root})` : `no such path: ${root}`);
  }

  try {
    let only: string[] | undefined;
    if (args.changedSince) {
      const r = spawnSync("git", ["-c", "core.fsmonitor=false", "-c", "core.quotepath=off", "diff", "--name-only", "-z", "--diff-filter=d", `${args.changedSince}...HEAD`], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
      const r2 = r.status === 0 ? r : spawnSync("git", ["-c", "core.fsmonitor=false", "-c", "core.quotepath=off", "diff", "--name-only", "-z", "--diff-filter=d", args.changedSince], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
      if (r2.status !== 0) die(`git diff against ${args.changedSince} failed: ${(r2.stderr || "").trim().split("\n")[0] || "unknown error"}`);
      only = r2.stdout.split("\0").filter(Boolean);
    }
    // Progress on stderr for long scans, only when a person is watching.
    const tty = process.stderr.isTTY && args.format === "text";
    const started = Date.now();
    const onProgress = tty ? (files: number, bytes: number) => { if (Date.now() - started > 1500) process.stderr.write(`\r  scanning… ${files} files, ${(bytes / 1048576).toFixed(0)} MB`); } : undefined;
    const result = await scan({ root, maxFileBytes: args.maxFileBytes, includeVendored: args.includeVendored, minSeverity: args.minSeverity, exclude: args.exclude, only, includeIgnored: args.includeIgnored, deep: args.deep, onProgress });
    if (tty) process.stderr.write("\r\x1b[K");
    if (remote) result.root = args.target;
    return emit(result, args);
  } finally {
    cleanup();
  }
}

function counts(result: ScanResult): Record<Severity, number> {
  const c = { info: 0, low: 0, medium: 0, high: 0, critical: 0 } as Record<Severity, number>;
  for (const f of result.findings) c[f.severity]++;
  return c;
}

/** Print the report, feed GitHub Actions outputs when present, and compute the exit code. */
function emit(result: ScanResult, args: Args): number {
  const summary = counts(result);
  const body = args.format === "json" ? JSON.stringify({ ...result, summary }, null, 2) : args.format === "sarif" ? renderSarif(result) : renderText(result, { verbose: args.verbose });
  if (args.output) writeFileSync(args.output, body + "\n");
  else process.stdout.write(body + "\n");
  const failing = args.failOn === "none" ? [] : result.findings.filter((f) => severityRank(f.severity) >= severityRank(args.failOn as Severity));
  try {
    const max = result.findings[0]?.severity ?? "none";
    // Only the human-readable run feeds GitHub outputs, so a SARIF pass does not write them twice.
    if (process.env.GITHUB_OUTPUT && args.format === "text") appendFileSync(process.env.GITHUB_OUTPUT, `findings=${result.findings.length}\nmax-severity=${max}\nfailed=${failing.length > 0}\n`);
    if (process.env.GITHUB_STEP_SUMMARY && args.format === "text") {
      const esc = (s: string) => s.replace(/[|<>`]/g, (ch) => `&#${ch.charCodeAt(0)};`).replace(/\s+/g, " ");
      const rows = result.findings.slice(0, 30).map((f) => `| ${f.severity} | ${f.ruleId} | ${esc(f.location.file)}:${f.location.line} | ${esc(f.title)} | ${esc((f.hidden ?? f.visible ?? "").slice(0, 140))} |`);
      appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### agent-xray: ${result.root}\n\n${result.findings.length ? `| severity | rule | where | finding | text |\n|---|---|---|---|---|\n${rows.join("\n")}\n` : "No hidden instructions or risky agent configuration found.\n"}\n`);
    }
  } catch { /* outputs are best-effort */ }
  return failing.length ? 1 : 0;
}
