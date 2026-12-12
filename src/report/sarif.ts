import type { ScanResult, Severity } from "../types.js";
import { VERSION } from "../version.js";

const LEVEL: Record<Severity, "error" | "warning" | "note" | "none"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "none",
};
const SECURITY_SEVERITY: Record<Severity, string> = { critical: "9.5", high: "8.0", medium: "5.5", low: "3.0", info: "0.0" };

/** SARIF 2.1.0 for GitHub code scanning and other tools. */
export function renderSarif(r: ScanResult): string {
  const rules = new Map<string, { id: string; name: string; shortDescription: { text: string }; properties: Record<string, unknown> }>();
  for (const f of r.findings) {
    if (!rules.has(f.ruleId)) {
      rules.set(f.ruleId, {
        id: f.ruleId,
        name: f.title.replace(/[^A-Za-z0-9]+/g, ""),
        shortDescription: { text: f.title },
        properties: { tags: ["security", "prompt-injection", "ai-agents"], "security-severity": SECURITY_SEVERITY[f.severity] },
      });
    }
  }
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "agent-xray", version: VERSION, informationUri: "https://github.com/agent-xray/agent-xray", rules: [...rules.values()] } },
        results: r.findings.map((f) => ({
          ruleId: f.ruleId,
          level: LEVEL[f.severity],
          message: {
            text: [f.title + ".", f.message, f.hidden ? `Hidden content: ${f.hidden}` : "", f.actions?.length ? `Actions: ${f.actions.join(" | ")}` : ""].filter(Boolean).join(" "),
          },
          locations: [{ physicalLocation: { artifactLocation: { uri: f.location.file }, region: { startLine: f.location.line, startColumn: f.location.column } } }],
          properties: { severity: f.severity, score: f.score, tier: f.tier, refs: f.refs ?? [] },
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
