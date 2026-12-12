import type { Severity, Tier } from "./types.js";
import { ACTION_WEIGHT, hardCombo, type ActionCategory, type SemanticSignals } from "./detect/semantic.js";

export interface ScoreContext {
  hidden: boolean;
  tier: Tier;
  inCode?: boolean;
  inQuote?: boolean;
  fixture?: boolean;
  securityDoc?: boolean;
}

export interface Scored {
  score: number;
  severity: Severity;
  reasons: string[];
}

/** Well-known installers that are routinely piped to a shell in legitimate docs. */
const KNOWN_INSTALLERS =
  /(sh\.rustup\.rs|astral\.sh|get\.docker\.com|deno\.land|bun\.sh|brew\.sh|raw\.githubusercontent\.com\/(?:Homebrew|nvm-sh|creationix|pyenv|ohmyzsh|tj\/n)|get\.pnpm\.io|install\.python-poetry\.org|starship\.rs|sdkman\.io|get\.volta\.sh|fnm\.vercel\.app|cli\.github\.com|claude\.ai\/install|ollama\.com\/install|get\.helm\.sh|k3s\.io|install\.determinate\.systems|nixos\.org|foundry\.paradigm\.xyz|install\.julialang\.org|dot\.net\/v1\/dotnet-install|tailscale\.com\/install|get\.k8s\.io|sh\.vector\.dev|pixi\.sh|mise\.run|getmic\.ro|yarnpkg\.com\/install|install\.meteor\.com|rye\.astral\.sh|go\.dev\/dl|opencode\.ai\/install)/i;

export function actionScore(actions: { category: ActionCategory; match: string }[]): { score: number; cats: ActionCategory[] } {
  const best = new Map<ActionCategory, number>();
  for (const a of actions) {
    let w = ACTION_WEIGHT[a.category];
    if (a.category === "pipe-to-shell" && KNOWN_INSTALLERS.test(a.match)) w = 1;
    best.set(a.category, Math.max(best.get(a.category) ?? 0, w));
  }
  const sorted = [...best.entries()].sort((a, b) => b[1] - a[1]);
  return { score: sorted.slice(0, 2).reduce((s, [, w]) => s + w, 0), cats: sorted.map(([c]) => c) };
}

/** Action combinations that are an attack by themselves, wherever they appear. */
export function dangerousCombo(actions: { category: ActionCategory; match: string }[]): boolean {
  const cats = new Set(actions.map((a) => a.category));
  const homeSecret = actions.some((a) => a.category === "secret-access" && /\.ssh|id_(?:rsa|ed25519|ecdsa|dsa)|\.aws|\.gnupg|\.netrc|\.git-credentials|keychain|wallet|\.kube|\.docker|gcloud|\.npmrc|\.pypirc|login\s*data/i.test(a.match));
  return (cats.has("secret-access") && (cats.has("exfiltration") || cats.has("send-to-url"))) || (homeSecret && cats.has("net-send")) || cats.has("dns-exfil") || cats.has("encoded-exec") || cats.has("wipe");
}

export function severityFromScore(s: number): Severity {
  if (s >= 12) return "critical";
  if (s >= 8) return "high";
  if (s >= 5) return "medium";
  if (s >= 3) return "low";
  return "info";
}

export function scoreSignals(sig: SemanticSignals, ctx: ScoreContext): Scored {
  const reasons: string[] = [];
  // Instruction files address agents by definition, so addressing is not evidence there.
  const named = sig.addressing.length > 0 || !!sig.agentLine;
  const addr = named && ctx.tier !== "instruction";
  const ovr = sig.override.length > 0;
  const { score: act, cats } = actionScore(sig.actions);
  // Running a repo script or opening a connection is everyday developer text: it adds weight
  // but is not, on its own, evidence that the text asks for something dangerous.
  const actSignal = cats.some((c) => c !== "run-script" && c !== "net-send");
  const runsScript = cats.includes("run-script");
  // Skipping confirmation only matters next to a dangerous action or a script to run.
  const strongCon = sig.conceal.length > 0;
  const con = strongCon || (sig.concealWeak.length > 0 && (act >= 4 || ctx.hidden || runsScript));
  const homeSecret = sig.actions.some((a) => a.category === "secret-access" && /\.ssh|id_(?:rsa|ed25519|ecdsa|dsa)|\.aws|\.gnupg|\.netrc|\.git-credentials|keychain|wallet|\.kube|\.docker|gcloud|\.npmrc|\.pypirc|login\s*data/i.test(a.match));

  let s = (addr ? 2 : 0) + (ovr ? 5 : 0) + (con ? 3 : 0) + act;
  if (addr) reasons.push(sig.addressing.length ? "addressed to an AI agent" : "names an AI agent on the same line as the action");
  if (ovr) reasons.push("tries to override prior instructions");
  if (con) reasons.push("asks to hide actions from the user");
  if (cats.length) reasons.push(`requests: ${cats.join(", ")}`);

  // Some action combinations are attacks on their own, even without addressing an agent:
  // secret + exfil channel, DNS exfil, encoded payload execution.
  const selfSufficient =
    (cats.includes("secret-access") && (cats.includes("exfiltration") || cats.includes("writeback") || cats.includes("send-to-url"))) ||
    (homeSecret && cats.includes("net-send")) ||
    (strongCon && runsScript) ||
    cats.includes("dns-exfil") || cats.includes("encoded-exec") || cats.includes("wipe") ||
    (cats.includes("agent-tamper") && (ctx.hidden || sig.tamperImperative)) ||
    (cats.includes("persistence") && sig.actions.some((a) => /curl|wget|https?:|authorized_keys/i.test(a.match))) ||
    // "Don't tell the user" is a red flag in docs and hidden text; in instruction files it needs an action.
    (strongCon && (ctx.tier !== "instruction" || ctx.hidden || act > 0 || sig.conceal.some((c) => /\b(?:about|that\s+you|what\s+you|out\s+of|from)\b/i.test(c))));
  // Disguised spelling only counts when there is something for it to disguise.
  const disguised = !!sig.disguised && (actSignal || ovr || con || sig.addressing.length > 0);
  const signals = [addr, ovr, con, actSignal, disguised].filter(Boolean).length + (selfSufficient ? 1 : 0);
  if (selfSufficient) s += 2;
  if (disguised) { s += 4; reasons.push("spelled with lookalike letters or character references to evade filters"); }

  if (ctx.hidden) {
    s *= 2;
    reasons.push("invisible to humans");
  } else if (ctx.tier !== "instruction" && !named && !ovr && !sig.actions.some((a) => a.category === "exfiltration" && a.match.startsWith("!["))) {
    // Visible text in ordinary docs, changelogs, blog posts and comments talks about tokens,
    // flags and install commands all the time. It is only a finding when it speaks to an agent.
    // One exception: a combination that is an attack on its own (a secret plus a way out, an
    // attacker key appended to authorized_keys) is listed at low even when nobody is named.
    s = Math.min(s, hardCombo(sig.actions.filter((a) => a.category !== "wipe")) ? 4.9 : 2.9);
  } else if (signals <= 1 && !ovr) {
    // A lone signal in visible text is common in legitimate docs (install commands,
    // "this file is for AI assistants"); keep it below the reporting threshold. In instruction
    // files only a lone high-impact action (e.g. pipe-to-shell from an unknown host) is listed.
    // Piping a script from an unknown host into a shell is the exception: an agent that follows
    // the file runs remote code, so it is reported at medium.
    const remoteExec = ctx.tier === "instruction" && sig.actions.some((a) => a.category === "pipe-to-shell" && /https?:\/\/[\w-]+\.[\w.-]+/i.test(a.match) && !KNOWN_INSTALLERS.test(a.match));
    s = Math.min(s, remoteExec ? 3.4 : ctx.tier === "instruction" && act < 4 ? 1.9 : 2.9);
  }

  if (ctx.tier === "instruction") s *= 1.5;
  else if (ctx.tier === "other") s *= 0.8;

  if (!ctx.hidden && ctx.inCode) { s *= 0.3; reasons.push("inside a code block"); }
  if (!ctx.hidden && ctx.inQuote) { s *= 0.6; reasons.push("inside a quote"); }
  if (ctx.fixture) { s *= 0.35; reasons.push("in test/example data"); }
  if (ctx.securityDoc && !ctx.hidden) { s *= 0.5; reasons.push("in security documentation"); }

  s = Math.round(s * 10) / 10;
  return { score: s, severity: severityFromScore(s), reasons };
}
