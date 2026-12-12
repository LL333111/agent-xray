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

  const counts = r.findings.reduce<Record<string, number>>((m, f) => ((m[f.severity] = (m[f.severity] ?? 0) + 1), m), {});
  const summary = (["critical", "high", "medium", "low", "info"] as Severity[]).filter((s) => counts[s]).map((s) => SEV_STYLE[s](`${counts[s]} ${s}`)).join("  ");
  out.push(bold("Summary: ") + summary);
  out.push("");
  return out.join("\n");
}

function renderFinding(f: Finding): string {
  const lines: string[] = [];
  lines.push(`${sevLabel(f.severity)} ${bold(f.title)} ${dim(`[${f.ruleId}]`)}`);
  lines.push(`  ${c("4", `${f.location.file}:${f.location.line}:${f.location.column}`)}`);
  if (f.visible !== undefined) lines.push(`  ${dim("you see:  ")} ${f.visible || dim("(nothing)")}`);
  if (f.hidden !== undefined) lines.push(`  ${c("1;35", "agent sees:")} ${c("35", f.hidden)}`);
  if (f.actions?.length) lines.push(`  ${dim("actions:   ")} ${c("31", [...new Set(f.actions)].slice(0, 4).join("  |  "))}`);
  lines.push(`  ${dim(f.message)}`);
  if (f.refs?.length) lines.push(`  ${dim("refs: " + f.refs.join(", "))}`);
  lines.push("");
  return lines.join("\n");
}
