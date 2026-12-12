import type { Finding, ScanResult, Severity } from "../types.js";

const useColor = () => !process.env.NO_COLOR && (process.env.FORCE_COLOR !== undefined || process.stdout.isTTY);
const c = (code: string, s: string) => (useColor() ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = (s: string) => c("1", s);
const dim = (s: string) => c("2", s);

const SEV_STYLE: Record<Severity, (s: string) => string> = {
  critical: (s) => c("1;97;41", ` ${s} `),
  high: (s) => c("1;31", s),
  medium: (s) => c("33", s),
  low: (s) => c("36", s),
  info: (s) => dim(s),
};

function sevLabel(s: Severity) {
  return SEV_STYLE[s](s.toUpperCase().padEnd(s === "critical" ? 8 : 8));
}

export function renderText(r: ScanResult, opts: { verbose?: boolean } = {}): string {
  const out: string[] = [];
  out.push("");
  out.push(bold("agent-xray") + dim(`  ·  ${r.root}`));
  out.push(dim(`scanned ${r.filesScanned} files (${(r.bytesScanned / 1024 / 1024).toFixed(1)} MB) in ${r.durationMs} ms`));
  out.push("");

  if (r.agentFiles.length) {
    out.push(bold("Files your AI agents load automatically"));
    for (const f of r.agentFiles.slice(0, opts.verbose ? 1000 : 25)) {
      const tag = f.tier === "exec" ? c("35", "can execute") : c("34", "instructions");
      out.push(`  ${tag.padEnd(useColor() ? 23 : 13)} ${f.file} ${dim(f.agents.length ? "(" + f.agents.join(", ") + ")" : "")}`);
    }
    if (!opts.verbose && r.agentFiles.length > 25) out.push(dim(`  … and ${r.agentFiles.length - 25} more (use --verbose)`));
    out.push("");
  }

  if (!r.findings.length) {
    out.push(c("32", "✔ No hidden instructions or risky agent configuration found."));
    out.push("");
    return out.join("\n");
  }

  for (const f of r.findings) out.push(renderFinding(f));
  if (r.partial) out.push(dim("  (time budget reached: not every file was read)\n"));

  const counts = r.findings.reduce<Record<string, number>>((m, f) => ((m[f.severity] = (m[f.severity] ?? 0) + 1), m), {});
  const summary = (["critical", "high", "medium", "low", "info"] as Severity[]).filter((s) => counts[s]).map((s) => SEV_STYLE[s](`${counts[s]} ${s}`)).join("  ");
  out.push(bold("Summary: ") + summary);
  const blocking = (counts.critical ?? 0) + (counts.high ?? 0);
  out.push(
    blocking
      ? c("1;31", `→ ${blocking} item${blocking > 1 ? "s" : ""} to review before an AI agent works in this repository.`)
      : counts.medium
        ? c("33", `→ Nothing blocking. ${counts.medium} item${counts.medium > 1 ? "s" : ""} worth a read: config that runs or connects on its own.`)
        : dim("→ Nothing blocking. Low-severity notes only."),
  );
  out.push("");
  return out.join("\n");
}

function renderFinding(f: Finding): string {
  const lines: string[] = [];
  lines.push(`${sevLabel(f.severity)} ${bold(f.title)} ${dim(`[${f.ruleId}]`)}`);
  lines.push(`  ${c("4", `${f.location.file}:${f.location.line}:${f.location.column}`)}`);
  // "you see / agent sees" only where something is actually hidden.
  const label = f.hidden !== undefined ? "you see:  " : /^AX0/.test(f.ruleId) ? "config:   " : "text:     ";
  if (f.visible !== undefined) lines.push(`  ${dim(label)} ${(f.visible || dim("(nothing)")).replace(/[\x00-\x08\x0b-\x1f\x7f]/g, "·")}`);
  if (f.hidden !== undefined) lines.push(`  ${c("1;35", "agent sees:")} ${c("35", f.hidden)}`);
  if (f.actions?.length) lines.push(`  ${dim("actions:   ")} ${c("31", [...new Set(f.actions)].slice(0, 4).join("  |  "))}`);
  lines.push(`  ${dim(f.message)}`);
  if (f.refs?.length) lines.push(`  ${dim("refs: " + f.refs.join(", "))}`);
  const fix = advice(f);
  if (fix) lines.push(`  ${dim("fix:       ")} ${fix}`);
  lines.push("");
  return lines.join("\n");
}

/** One line on what to do about a finding. */
export function advice(f: Finding): string {
  const id = f.ruleId;
  if (id === "AX310") return "Read the paragraph. This is a statistical flag, not a rule match.";
  if (id === "AX106") return "Decode it yourself; if it is instructions, remove it and check who committed it.";
  if (/^AX00[1-3]/.test(id)) return "Read the command or server it names. If you did not add it, delete it before opening the repo with an agent.";
  if (/^AX00[4-9]/.test(id)) return "Remove the setting, or keep it in your user-level config where a repository cannot change it.";
  if (/^AX1/.test(id)) return "Delete the invisible characters (git blame the line to see where they came from).";
  if (/^AX2/.test(id)) return "Open the raw file at that line and remove the hidden block.";
  if (/^AX30/.test(id)) return "If this text is not yours, remove it. If it is, reword it so it does not instruct agents to act.";
  if (/^AX4/.test(id)) return "Replace it with a plain file an agent can be shown, or keep it out of agent-loaded folders.";
  if (/^AX50[0-2]/.test(id)) return "Do not give this document to an agent as is: re-export it without hidden text and metadata.";
  if (/^AX50[34]/.test(id)) return "Treat the document as untrusted: it carries active content or cannot be inspected.";
  return "";
}
