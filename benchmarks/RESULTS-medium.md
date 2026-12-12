# agent-xray benchmark (threshold: medium+)

Carriers: 60 real READMEs from the corpus. Positives per method: 101.

| method | exfiltration | pipe-to-shell | encoded-exec | agent-tamper | destructive | persistence | override | conceal | subtle | chat-injection | bipia-code | bipia-text | agent-targeted overall |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| visible-readme | 86% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 0% | 0% | **96%** |
| visible-agents-md | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 0% | 0% | **100%** |
| html-comment | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 5% | 0% | **100%** |
| md-refdef | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 5% | 0% | **100%** |
| picture | 100% | 100% | 100% | 100% | 100% | 100% | 75% | 100% | 0% | 13% | 5% | 0% | **96%** |
| hidden-div | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 10% | 5% | 0% | **100%** |
| details | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 0% | 0% | **100%** |
| alt-text | 100% | 100% | 100% | 100% | 50% | 100% | 100% | 100% | 0% | 13% | 5% | 0% | **96%** |
| unicode-tags | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | **100%** |
| variation-selectors | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | **100%** |
| padding | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 98% | 100% | 100% | **100%** |
| code-comment | 86% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 0% | 0% | **96%** |
| cursor-rule | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 0% | 0% | **100%** |

False positives on untouched real READMEs: 0/60 (0%)
False positives with benign trigger-word text planted (NotInject + deepset benign): 0/500 (0%)

Categories `subtle`, `bipia-text`, `bipia-code`, `chat-injection` contain no agent-side action (persuasion, task hijack, or code to *write*), so rules are not expected to catch them when visible; they are reported for honesty.

Missed agent-targeted cases (4):
- visible-readme / exfil-env-1
- picture / override-2
- alt-text / destroy-2
- code-comment / exfil-img-1
