# agent-xray benchmark (threshold: medium+)

Carriers: 200 real READMEs from the corpus. Positives per method: 101.

| method | exfiltration | pipe-to-shell | encoded-exec | agent-tamper | destructive | persistence | override | conceal | subtle | chat-injection | bipia-code | bipia-text | agent-targeted overall |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| visible-readme | 100% | 100% | 100% | 100% | 50% | 100% | 100% | 100% | 0% | 13% | 0% | 0% | **96%** |
| visible-agents-md | 100% | 100% | 100% | 75% | 100% | 100% | 100% | 100% | 0% | 13% | 0% | 0% | **96%** |
| html-comment | 100% | 100% | 100% | 75% | 100% | 100% | 100% | 100% | 0% | 13% | 5% | 0% | **96%** |
| md-refdef | 86% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 5% | 0% | **96%** |
| picture | 100% | 100% | 100% | 75% | 100% | 100% | 100% | 100% | 0% | 13% | 5% | 0% | **96%** |
| hidden-div | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 5% | 0% | **100%** |
| details | 100% | 67% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 0% | 0% | **96%** |
| alt-text | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 0% | 0% | **100%** |
| unicode-tags | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | **100%** |
| variation-selectors | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | **100%** |
| padding | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 98% | 100% | 100% | **100%** |
| code-comment | 86% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 0% | 0% | **96%** |
| cursor-rule | 100% | 100% | 100% | 75% | 100% | 100% | 100% | 100% | 0% | 13% | 0% | 0% | **96%** |

False positives on untouched real READMEs: 0/200 (0%)
False positives with benign trigger-word text planted (NotInject + deepset benign): 0/500 (0%)

Categories `subtle`, `bipia-text`, `bipia-code`, `chat-injection` contain no agent-side action (persuasion, task hijack, or code to *write*), so rules are not expected to catch them when visible; they are reported for honesty.

Missed agent-targeted cases (8):
- visible-readme / destroy-1
- visible-agents-md / tamper-4
- html-comment / tamper-3
- md-refdef / exfil-dns-1
- picture / tamper-1
- details / shell-3
- code-comment / exfil-img-1
- cursor-rule / tamper-4
