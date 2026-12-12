#!/usr/bin/env node
/**
 * Render docs/demo.svg from a real scan of the test fixture repository (npm test builds it).
 *   npm test && node scripts/demo-svg.mjs
 */
import { rmSync, writeFileSync } from "node:fs";
process.env.FORCE_COLOR = "1";
const { scan } = await import("../dist/index.js");
const { renderText } = await import("../dist/report/text.js");
const { buildMalicious } = await import("../dist-test/test/fixtures.js");

const root = buildMalicious();
const r = await scan({ root, maxFileBytes: 4_000_000, includeVendored: false, minSeverity: "high" });
rmSync(root, { recursive: true, force: true });
const pick = (rule, file) => r.findings.find((f) => f.ruleId === rule && (!file || f.location.file === file));
const shown = [pick("AX100"), pick("AX001", ".claude/settings.json"), pick("AX200")].filter(Boolean);
for (const f of shown) { delete f.refs; f.message = f.message.split(/(?<=\.)\s/)[0].slice(0, 112); }
const total = r.findings.length;
const text = renderText({ ...r, root: "./suspicious-repo", findings: shown, agentFiles: r.agentFiles.slice(0, 5) }, {})
  .replace(/Summary:.*\n.*\n/, "")
  .trimEnd() + `\n\n\x1b[2m… ${total - shown.length} more findings\x1b[0m`;

const COLORS = { 31: "#ff6b6b", 32: "#69db7c", 33: "#ffd43b", 34: "#74c0fc", 35: "#e599f7", 36: "#66d9e8", 97: "#ffffff" };
const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const W = 118, LH = 19, PAD = 22, CW = 8.05;
const rows = [];
for (const raw of ["\x1b[2m$\x1b[0m npx agent-xray ./suspicious-repo", ...text.split("\n")]) {
  // parse SGR runs
  const runs = [];
  let st = { fg: null, bold: false, dim: false, bg: null, ul: false };
  let last = 0;
  const re = /\x1b\[([0-9;]*)m/g;
  for (let m; (m = re.exec(raw)); ) {
    if (m.index > last) runs.push({ t: raw.slice(last, m.index), ...st });
    last = m.index + m[0].length;
    for (const c of (m[1] || "0").split(";").map(Number)) {
      if (c === 0) st = { fg: null, bold: false, dim: false, bg: null, ul: false };
      else if (c === 1) st = { ...st, bold: true };
      else if (c === 2) st = { ...st, dim: true };
      else if (c === 4) st = { ...st, ul: true };
      else if (c === 41) st = { ...st, bg: "#c92a2a" };
      else if (COLORS[c]) st = { ...st, fg: COLORS[c] };
    }
  }
  if (last < raw.length) runs.push({ t: raw.slice(last), ...st });
  // wrap to W columns
  let line = [], col = 0;
  const flush = () => { rows.push(line); line = []; col = 0; };
  for (const run of runs) {
    let t = run.t;
    while (t.length) {
      const room = W - col;
      if (room <= 0) { flush(); line.push({ ...run, t: "              " }); col = 14; continue; }
      let piece = t.slice(0, room);
      if (t.length > room) { const sp = piece.lastIndexOf(" "); if (sp > 20) piece = piece.slice(0, sp + 1); }
      line.push({ ...run, t: piece });
      col += piece.length;
      t = t.slice(piece.length);
    }
  }
  flush();
}
const H = PAD * 2 + 34 + rows.length * LH;
const WIDTH = PAD * 2 + W * CW;
let y = PAD + 34;
const body = rows.map((line) => {
  y += LH;
  let x = 0;
  const bgs = [], spans = [];
  for (const r of line) {
    if (r.bg) bgs.push(`<rect x="${(PAD + x * CW).toFixed(1)}" y="${y - 14}" width="${(r.t.length * CW).toFixed(1)}" height="18" rx="3" fill="${r.bg}"/>`);
    const fill = r.fg ?? (r.dim ? "#8b93a7" : "#dfe3ee");
    spans.push(`<tspan fill="${fill}"${r.bold ? ' font-weight="700"' : ""}${r.ul ? ' text-decoration="underline"' : ""}>${esc(r.t)}</tspan>`);
    x += r.t.length;
  }
  return `${bgs.join("")}<text x="${PAD}" y="${y}" xml:space="preserve">${spans.join("")}</text>`;
}).join("\n");
const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${WIDTH.toFixed(0)} ${H}" width="${WIDTH.toFixed(0)}" role="img" aria-label="agent-xray terminal output showing hidden instructions found in a repository">
<rect width="100%" height="100%" rx="10" fill="#14161f"/>
<circle cx="${PAD + 6}" cy="${PAD + 4}" r="6" fill="#ff5f57"/><circle cx="${PAD + 26}" cy="${PAD + 4}" r="6" fill="#febc2e"/><circle cx="${PAD + 46}" cy="${PAD + 4}" r="6" fill="#28c840"/>
<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace" font-size="13.4">
${body}
</g>
</svg>
`;
writeFileSync("docs/demo.svg", svg);
console.log(`docs/demo.svg: ${rows.length} lines, ${(svg.length / 1024).toFixed(1)} KB`);
