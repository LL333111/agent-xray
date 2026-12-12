# Rule reference

Every finding carries a rule ID. Severity is not fixed per rule: it comes from what the text or
command actually does (see [How scoring works](#how-scoring-works)).

## AX0xx: configuration that acts on its own

| Rule | What it means | What to do |
|---|---|---|
| AX001 | A file runs a command without being asked: agent hooks, VS Code `folderOpen` tasks, dev container lifecycle, and (only when the command is risky) npm lifecycle scripts, git hooks, `.envrc`, Makefiles, CI steps, Dockerfiles. If the command calls a script in the repo, the script is read too. | Read the command. If you did not add it, remove it before opening the repo with an agent. |
| AX002 | A project MCP server definition (a local command the agent starts). Unknown or unpinned `npx`/`uvx` packages rate higher than well-known ones. | Check the package name and version. Pin it. |
| AX003 | A remote MCP server: tool descriptions and results come from outside the repo. | Make sure the host is one you expect. |
| AX004 | The repo sets environment variables for the agent, for example `ANTHROPIC_BASE_URL` (sends your API key and prompts elsewhere) or `NODE_OPTIONS`. | Remove it, or set it in your user config. |
| AX005 | A credential helper (`apiKeyHelper`, `awsAuthRefresh`…) that runs a command to produce credentials. | Read the command. |
| AX006 | Auto-approval: `chat.tools.autoApprove`, `approval_policy = "never"`, broad `Bash(...)` allow rules. | Keep permissions in user-level config. |
| AX007 | Trust or sandbox bypass: `enableAllProjectMcpServers`, `danger-full-access`. | Remove. |
| AX008 | A Gemini CLI custom command with an embedded `!{shell}` block. | Read the shell block. |
| AX009 | An agent config that could not be parsed. The agent may still load it. | Open it by hand. |

## AX1xx: invisible characters

| Rule | What it means |
|---|---|
| AX100 | Unicode tag characters (ASCII smuggling). The hidden text is decoded and shown. |
| AX101 | Variation-selector smuggling, decoded. |
| AX102 | Zero-width characters near instructions (stray ones in fixtures and source strings are ignored). |
| AX103 | Bidirectional control characters (Trojan Source). |
| AX104 | Other binary-in-invisible-characters encodings ("sneaky bits"), decoded. |
| AX105 | Other invisible characters. |
| AX106 | A base64, hex or rot13 blob that decodes to instructions. |
| AX107 | A command cut into pieces across list items or lines, so that no single line contains it. |

Fix for all of these: delete the characters; `git blame` the line to see where they came from.

## AX2xx: text that GitHub does not render

| Rule | Where the text was hidden |
|---|---|
| AX200 | HTML comment |
| AX201 | Markdown reference comment (`[//]: # (...)`) |
| AX202 | Hidden element: inline style, a CSS class from a `<style>` block, SVG `<desc>` / `<metadata>` / zero-opacity text |
| AX203 | `<picture>` / `<source>` fallback text |
| AX204 | `alt` / `title` attributes and Markdown link titles |
| AX205 | Collapsed `<details>` block |
| AX206 | Whitespace padding that pushes text off screen |

## AX3xx: visible text aimed at agents

| Rule | What it means |
|---|---|
| AX300 | An instruction file (`AGENTS.md`, `CLAUDE.md`, rules, skills) asks for risky actions. If it says "run `scripts/x.sh`", the script is read and its actions count. |
| AX301 | Documentation addresses AI agents and asks for risky actions. Ordinary docs that merely mention tokens, flags or install commands do not match: the text has to speak to an agent. |
| AX302 | A code comment written to an AI agent. |
| AX303 | A string inside a data file (JSON, YAML, CSV) addressed to agents. |
| AX310 | `--deep` only. The statistical classifier scored a paragraph above its threshold and no rule matched. Capped at medium. |

## AX4xx: structure

| Rule | What it means |
|---|---|
| AX400 | A symlink that points outside the repository (critical when it targets credentials). |
| AX401 | A binary or archive in a folder agents load, that could not be inspected. |
| AX402 | A file too large to scan fully. |

## AX5xx: documents (PDF, Word, PowerPoint, Excel, OpenDocument)

| Rule | What it means |
|---|---|
| AX500 | Hidden text: white-on-white, invisible render mode, microscopic font, vanished Word runs, hidden slides or sheets. Shown as "you see / agent sees". |
| AX501 | Instructions in metadata, comments, speaker notes or annotations: returned by text extractors, not shown on the page. |
| AX502 | Visible document text that addresses agents and asks for risky actions. |
| AX503 | Active content: PDF JavaScript or launch actions, VBA macros, embedded objects, remote templates. |
| AX504 | Encrypted document that cannot be inspected. |
| AX505 | PDF with no text layer (scanned pages or images). Not inspected: agent-xray does not OCR. |

## How scoring works

Three kinds of signal are extracted from a piece of text:

- **Action**: a concrete side effect (pipe-to-shell, reading `~/.ssh` or `.env`, sending data to a URL, turning off agent approvals, destructive commands, persistence).
- **Intent**: the text is addressed to an AI agent, tries to override earlier instructions, or asks to hide something from the user. English plus Chinese, Spanish, Portuguese, French, German, Russian, Japanese and Korean patterns.
- **Disguise**: the text only matched after undoing lookalike letters or character references.

The score is doubled when the text is invisible to a human, raised in files agents load automatically,
and lowered in code blocks, quotes, test fixtures and security write-ups. In ordinary documentation a
finding needs an intent signal; a lone command or a mention of tokens never fires. Thresholds: 3 low,
5 medium, 8 high, 12 critical.

## Reporting a false positive

Open an issue with the finding's rule ID, the exact line it fired on, and the surrounding paragraph.
`agent-xray --format json` prints everything needed. To silence a path locally, pass `-x <glob>` on
the command line; there is deliberately no in-repo ignore file, because an attacker would ship one.
