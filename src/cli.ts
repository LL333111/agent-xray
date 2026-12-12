import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import * as nodePath from "node:path";
import { scan } from "./scanner.js";
import { renderText } from "./report/text.js";
import { renderSarif } from "./report/sarif.js";
import { SEVERITIES, severityRank, type Severity } from "./types.js";
import { VERSION } from "./version.js";
import { hookMain } from "./hook.js";

const HELP = `agent-xray ${VERSION} — see what your AI coding agent sees.

Scan a repository for hidden prompt injection and auto-executing agent
configuration before Claude Code, Codex, Gemini CLI, Cursor or Copilot reads it.

Usage
  agent-xray [scan] [path | github-url]   (default: current directory)
  agent-xray hook claude                  Claude Code hook (SessionStart / PostToolUse)
  agent-xray hook generic [--path p] [f]  redact text from stdin or file, print JSON
  agent-xray hook config                  print the Claude Code settings snippet

Options
  -f, --format <text|json|sarif>   output format (default: text)
  -o, --output <file>              write report to a file
      --fail-on <severity>         exit 1 if a finding is at least this severe
                                   (default: high; "none" to always exit 0)
      --min-severity <severity>    hide findings below this (default: low)
      --max-file-size <bytes>      read at most this many bytes per file (default: 4000000)
      --include-vendored           also scan node_modules, vendor, dist, ...
  -x, --exclude <glob>             skip paths (repeatable), e.g. -x "corpus/**" -x docs/legacy
  -v, --verbose                    list every agent-loaded file
  -h, --help                       show help
      --version                    show version

Severities: ${SEVERITIES.join(", ")}

Examples
  npx agent-xray                          scan the current repo
  npx agent-xray https://github.com/o/r   clone (shallow, no hooks) and scan
  npx agent-xray -f sarif -o xray.sarif   for GitHub code scanning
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
}

function parseArgs(argv: string[]): Args {
  const a: Args = { target: ".", format: "text", failOn: "high", minSeverity: "low", maxFileBytes: 4_000_000, includeVendored: false, verbose: false, exclude: [] };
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
      default:
        if (x.startsWith("-")) die(`unknown option ${x}`);
        rest.push(x);
    }
  }
  if (rest[0] === "scan") rest.shift();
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
    "-c", "core.hooksPath=/dev/null",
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
  const remote = /^(?:https?:\/\/|git@)/.test(args.target) || (GH_URL.test(args.target) && !existsSync(args.target));
  let root = args.target;
  let cleanup = () => {};
  if (remote) {
    if (args.format === "text") process.stderr.write(`cloning ${args.target} …\n`);
    const c = cloneRemote(args.target);
    root = c.dir;
    cleanup = c.cleanup;
  } else if (!existsSync(root)) die(`no such path: ${root}`);

  try {
    const result = await scan({ root, maxFileBytes: args.maxFileBytes, includeVendored: args.includeVendored, minSeverity: args.minSeverity, exclude: args.exclude });
    if (remote) result.root = args.target;
    const body = args.format === "json" ? JSON.stringify(result, null, 2) : args.format === "sarif" ? renderSarif(result) : renderText(result, { verbose: args.verbose });
    if (args.output) writeFileSync(args.output, body + "\n");
    else process.stdout.write(body + "\n");
    if (args.failOn === "none") return 0;
    const threshold = severityRank(args.failOn);
    return result.findings.some((f) => severityRank(f.severity) >= threshold) ? 1 : 0;
  } finally {
    cleanup();
  }
}
