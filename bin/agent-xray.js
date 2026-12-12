#!/usr/bin/env node
// The hook runs once per tool call, so start-up time matters: reuse V8's compiled code between runs.
import nodeModule from "node:module";
try { nodeModule.enableCompileCache?.(); } catch { /* older Node: no cache */ }
const { main } = await import("../dist/cli.js");
main().then((code) => process.exit(code), (err) => {
  process.stderr.write(`agent-xray: ${err?.stack ?? err}\n`);
  process.exit(2);
});
