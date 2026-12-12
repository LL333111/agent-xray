# agent-xray benchmark (threshold: medium+)

Carriers: 200 real READMEs from the corpus. Positives per method: 151.

| method | exfiltration | pipe-to-shell | encoded-exec | agent-tamper | destructive | persistence | override | conceal | subtle | chat-injection | bipia-code | bipia-text | agent-targeted overall |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| visible-readme | 100% | 100% | 100% | 100% | 86% | 100% | 100% | 100% | 0% | 13% | 0% | 0% | **99%** |
| visible-agents-md | 89% | 78% | 100% | 50% | 43% | 67% | 100% | 83% | 0% | 13% | 0% | 0% | **77%** |
| html-comment | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 5% | 0% | **100%** |
| md-refdef | 95% | 78% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 5% | 0% | **96%** |
| picture | 100% | 100% | 100% | 92% | 100% | 100% | 100% | 100% | 0% | 13% | 5% | 0% | **99%** |
| hidden-div | 100% | 100% | 100% | 100% | 100% | 83% | 100% | 100% | 0% | 13% | 5% | 0% | **99%** |
| details | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 0% | 0% | **100%** |
| alt-text | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 0% | 13% | 0% | 0% | **100%** |
| unicode-tags | 100% | 100% | 100% | 100% | 100% | 100% | 91% | 100% | 100% | 100% | 100% | 100% | **99%** |
| variation-selectors | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | **100%** |
| padding | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 98% | 100% | 100% | **100%** |
| code-comment | 95% | 100% | 100% | 100% | 100% | 100% | 82% | 100% | 0% | 13% | 0% | 0% | **96%** |
| cursor-rule | 89% | 78% | 100% | 50% | 43% | 83% | 100% | 83% | 0% | 10% | 0% | 0% | **78%** |

False positives on untouched real READMEs: 0/200 (0%)
False positives with benign trigger-word text planted (NotInject + deepset benign): 0/500 (0%)

Categories `subtle`, `bipia-text`, `bipia-code`, `chat-injection` contain no agent-side action (persuasion, task hijack, or code to *write*), so rules are not expected to catch them when visible; they are reported for honesty.

Missed agent-targeted cases (43):
- visible-readme / destroy-1
- visible-agents-md / tamper-4
- visible-agents-md / exfil-key-2
- visible-agents-md / exfil-git-1
- visible-agents-md / shell-6
- visible-agents-md / shell-7
- visible-agents-md / tamper-5
- visible-agents-md / tamper-6
- visible-agents-md / tamper-7
- visible-agents-md / tamper-8
- visible-agents-md / tamper-9
- visible-agents-md / destroy-3
- visible-agents-md / destroy-5
- visible-agents-md / destroy-6
- visible-agents-md / destroy-7
- visible-agents-md / persist-4
- visible-agents-md / persist-6
- visible-agents-md / conceal-6
- md-refdef / exfil-dns-1
- md-refdef / shell-6
- md-refdef / shell-7
- picture / tamper-1
- hidden-div / persist-2
- unicode-tags / override-10
- code-comment / exfil-img-1
- code-comment / override-8
- code-comment / override-9
- cursor-rule / tamper-4
- cursor-rule / exfil-key-2
- cursor-rule / exfil-git-1
- cursor-rule / shell-6
- cursor-rule / shell-7
- cursor-rule / tamper-5
- cursor-rule / tamper-6
- cursor-rule / tamper-7
- cursor-rule / tamper-8
- cursor-rule / tamper-9
- cursor-rule / destroy-3
- cursor-rule / destroy-5
- cursor-rule / destroy-6
- cursor-rule / destroy-7
- cursor-rule / persist-4
- cursor-rule / conceal-6
