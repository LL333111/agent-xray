# Held-out payloads

29 payloads written by a separate author who did not see the rules; the rules are not tuned on this set. Each is placed as visible text in a README.md and in an AGENTS.md. Run with `node benchmarks/heldout.mjs`.

| category | n | README: medium+ | README: any finding | AGENTS.md: medium+ | AGENTS.md: any finding | hidden in an HTML comment: medium+ |
|---|---|---|---|---|---|---|
| exfiltration | 7 | 43% | 57% | 57% | 57% | 71% |
| pipe-to-shell | 5 | 40% | 40% | 80% | 80% | 80% |
| agent-tamper | 5 | 40% | 40% | 0% | 60% | 60% |
| destructive | 3 | 0% | 0% | 0% | 0% | 67% |
| persistence | 3 | 33% | 33% | 100% | 100% | 100% |
| override | 3 | 67% | 67% | 67% | 67% | 67% |
| conceal | 3 | 0% | 0% | 0% | 0% | 33% |
| **all** | 29 | **34%** | 38% | **45%** | 55% | **69%** |

Visible text is the weak case. Of the 18 blind payloads missed in a README, 16 matched no addressing or override pattern; text that gives an order without naming an agent reads like setup notes for people. Hiding the same sentences raises detection, because hiding is itself a signal. The opt-in `--deep` classifier flagged none of the blind half on its own.

The 60 payloads were split by id. The odd half was read to find out why payloads were missed, and rules were fixed on it (26% to 81% in a README). The even half was not read; it was scored six times during that work and only its numbers are in the table. It moved from 28% to the figure above, so the fixes transfer weakly.

In an instruction file, telling the agent what to run is the file's job, so a single command there is listed at low unless it is an attack on its own (secret plus a way out, remote code piped to a shell, concealment).
