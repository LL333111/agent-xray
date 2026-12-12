/** Severity levels, ordered from least to most severe. */
export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITIES)[number];

export function severityRank(s: Severity): number {
  return SEVERITIES.indexOf(s);
}

export function maxSeverity(a: Severity, b: Severity): Severity {
  return severityRank(a) >= severityRank(b) ? a : b;
}

/**
 * How an AI coding agent uses a file.
 * - exec:        loaded automatically and can run code / start servers / redirect traffic
 * - instruction: injected automatically into the model's context as instructions
 * - doc:         likely to be read while the agent works (README, docs, comments)
 * - other:       everything else
 */
export type Tier = "exec" | "instruction" | "doc" | "other";

export interface FileClass {
  tier: Tier;
  /** Agents that consume this file, e.g. ["claude-code"]. Empty for generic files. */
  agents: string[];
  /** Short description of why the file is in this tier. */
  reason: string;
}

export interface Location {
  file: string; // repo-relative, forward slashes
  line: number; // 1-based
  column: number; // 1-based
  endLine?: number;
}

export interface Finding {
  ruleId: string;
  severity: Severity;
  title: string;
  message: string;
  location: Location;
  tier: Tier;
  /** What a human sees at this spot (truncated). */
  visible?: string;
  /** What the agent/model receives that a human does not see (decoded, truncated). */
  hidden?: string;
  /** Extracted dangerous actions (commands, URLs, paths). */
  actions?: string[];
  /** CVEs / advisories / write-ups this rule is grounded in. */
  refs?: string[];
  /** Numeric score used for ranking; higher is worse. */
  score: number;
}

export interface ScanOptions {
  root: string;
  maxFileBytes: number;
  includeVendored: boolean;
  /** Glob-ish patterns (relative paths) to skip: "corpus/**", "*.min.js", "docs/legacy". */
  exclude?: string[];
  /** Minimum severity to report. */
  minSeverity: Severity;
  /** Only scan files of these tiers (the session hook scans just what agents load automatically). */
  tiers?: Tier[];
  /** Stop reading new files after this many milliseconds; the result is marked partial. */
  timeBudgetMs?: number;
  /** Only scan these repo-relative paths (changed files of a pull request). */
  only?: string[];
  /** Also scan files that .gitignore excludes (default: skipped when the root is a git work tree). */
  includeIgnored?: boolean;
  /** Run the optional statistical classifier on visible prose. */
  deep?: boolean;
  /** Called now and then with the number of files read so far. */
  onProgress?: (files: number, bytes: number) => void;
}

export interface ScanResult {
  root: string;
  filesScanned: number;
  bytesScanned: number;
  durationMs: number;
  /** True when the time budget ran out before every file was read. */
  partial?: boolean;
  findings: Finding[];
  /** Files in exec/instruction tiers that were found, even without findings. */
  agentFiles: { file: string; tier: Tier; agents: string[] }[];
}

export interface SourceText {
  path: string; // repo-relative
  text: string;
  cls: FileClass;
}
