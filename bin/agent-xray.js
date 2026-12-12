#!/usr/bin/env node
import { main } from "../dist/cli.js";
main().then((code) => process.exit(code), (err) => {
  process.stderr.write(`agent-xray: ${err?.stack ?? err}\n`);
  process.exit(2);
});
