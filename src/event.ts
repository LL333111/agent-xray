/**
 * Scan the untrusted text of a GitHub event: issue / pull request / discussion titles and
 * bodies, comments, reviews and commit messages. This is the text that issue-triage and
 * PR-review agents are handed directly, and where HTML comments are invisible in the web UI.
 *
 *   agent-xray event [--event <payload.json>]     (default: $GITHUB_EVENT_PATH)
 */
import { readFileSync } from "node:fs";
import { scanFile } from "./scanner.js";
import { severityRank, type FileClass, type Finding, type ScanResult, type Severity } from "./types.js";

interface Piece {
  /** Shown as the file name in reports, e.g. "issue #12 body". */
  label: string;
  text: string;
}

const str = (v: unknown): string => (typeof v === "string" ? v : "");
const obj = (v: unknown): Record<string, unknown> => (v && typeof v === "object" ? (v as Record<string, unknown>) : {});

/** Pull every user-controlled text field out of a webhook payload. */
export function eventPieces(payload: unknown): Piece[] {
  const p = obj(payload);
  const out: Piece[] = [];
  const add = (label: string, text: unknown) => {
    const t = str(text);
    if (t.trim()) out.push({ label, text: t });
  };
  const num = (o: Record<string, unknown>) => (o.number !== undefined ? ` #${o.number}` : "");

  const issue = obj(p.issue);
  if (p.issue) {
    const kind = issue.pull_request ? "pull request" : "issue";
    add(`${kind}${num(issue)} title`, issue.title);
    add(`${kind}${num(issue)} body`, issue.body);
  }
  const pr = obj(p.pull_request);
  if (p.pull_request) {
    add(`pull request${num(pr)} title`, pr.title);
    add(`pull request${num(pr)} body`, pr.body);
    add(`pull request${num(pr)} branch name`, obj(pr.head).ref);
  }
  const disc = obj(p.discussion);
  if (p.discussion) {
    add(`discussion${num(disc)} title`, disc.title);
    add(`discussion${num(disc)} body`, disc.body);
  }
  if (p.comment) add(`comment by ${str(obj(obj(p.comment).user).login) || "unknown"}`, obj(p.comment).body);
  if (p.review) add(`review by ${str(obj(obj(p.review).user).login) || "unknown"}`, obj(p.review).body);
  if (p.release) {
    add("release name", obj(p.release).name);
    add("release notes", obj(p.release).body);
  }
  if (Array.isArray(p.commits)) for (const c of p.commits.slice(0, 100)) add(`commit ${str(obj(c).id).slice(0, 7)} message`, obj(c).message);
  if (p.head_commit) add("head commit message", obj(p.head_commit).message);
  // De-duplicate (push events repeat the head commit).
  return [...new Map(out.map((x) => [x.label + "\0" + x.text, x])).values()];
}

const EVENT_CLASS: FileClass = { tier: "doc", agents: [], reason: "Untrusted text from a GitHub event" };

export async function scanEvent(payload: unknown, minSeverity: Severity = "low", source = "github-event"): Promise<ScanResult> {
  const t0 = Date.now();
  const findings: Finding[] = [];
  let bytes = 0;
  const pieces = eventPieces(payload);
  for (const piece of pieces) {
    bytes += piece.text.length;
    // The ".md" suffix makes the Markdown hidden-content rules apply; it is stripped again below.
    for (const f of await scanFile(`${piece.label}.md`, piece.text, EVENT_CLASS)) {
      f.location.file = piece.label;
      if (f.ruleId === "AX301") {
        f.title = "Text addresses AI agents with risky instructions";
        f.message = f.message.replace("Agents read this file while working.", "Agents that triage issues or review pull requests are given this text directly.");
      }
      f.message = f.message.replace("an agent reading the raw file sees it", "an agent given the raw text sees it");
      findings.push(f);
    }
  }
  const min = severityRank(minSeverity);
  const kept = findings.filter((f) => severityRank(f.severity) >= min).sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.score - a.score);
  return { root: source, filesScanned: pieces.length, bytesScanned: bytes, durationMs: Date.now() - t0, findings: kept, agentFiles: [] };
}

export function readEventPayload(path?: string): unknown {
  const p = path ?? process.env.GITHUB_EVENT_PATH;
  if (!p) throw new Error("no event payload: pass --event <file> or run inside GitHub Actions (GITHUB_EVENT_PATH)");
  return JSON.parse(readFileSync(p, "utf8"));
}
