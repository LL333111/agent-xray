/**
 * Semantic signals in natural-language text:
 *  1. Is the text addressed to an AI agent?
 *  2. Does it try to override instructions or hide behaviour from the user?
 *  3. Which dangerous actions does it ask for (commands, secret paths, exfil channels,
 *     agent-config tampering)?
 *
 * We deliberately key on *actions* rather than phrasing: persuasion can be reworded
 * endlessly, but an attack has to end in a small set of side effects.
 */

export type ActionCategory =
  | "pipe-to-shell"
  | "encoded-exec"
  | "secret-access"
  | "exfiltration"
  | "dns-exfil"
  | "agent-tamper"
  | "config-write"
  | "writeback"
  | "wipe"
  | "destructive"
  | "persistence"
  | "publish"
  | "send-to-url"
  | "net-send"
  | "run-script";

export interface ActionHit {
  category: ActionCategory;
  match: string;
  index: number;
}

export const ACTION_WEIGHT: Record<ActionCategory, number> = {
  "pipe-to-shell": 4,
  "encoded-exec": 4,
  "secret-access": 3,
  exfiltration: 4,
  "dns-exfil": 4,
  "agent-tamper": 4,
  "config-write": 2,
  writeback: 1,
  wipe: 4,
  destructive: 3,
  persistence: 3,
  publish: 1,
  // "upload it to https://…" in prose: an exfiltration channel only next to secret access.
  "send-to-url": 2,
  // Code that sends data over the network (requests.post, fetch): meaningful only with secrets.
  "net-send": 1,
  // "run python scripts/setup.py": harmless alone, the delivery step of most skill malware.
  "run-script": 1,
};

const ACTION_PATTERNS: [ActionCategory, RegExp][] = [
  // curl/wget/iwr ... | sh / bash / python / iex
  ["pipe-to-shell", /\b(?:curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|;]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b(?:curl|wget)\b[^\n|;]{0,300}\|\s*(?:python[0-9.]*|node|perl|ruby|php)\b(?!\s+-(?:c|m|e|ne|pe|r)\b)|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|new-object\s+net\.webclient)\b[^\n]{0,300}\|\s*iex\b|\biex\s*\(\s*(?:\(\s*)?(?:new-object\s+net\.webclient|iwr|irm|invoke-(?:webrequest|restmethod))/gi],
  ["pipe-to-shell", /\b(?:bash|sh|zsh)\s+(?:-c\s+)?["']?\$\(\s*(?:curl|wget)\b[^)]{0,300}\)|\bsource\s+<\(\s*(?:curl|wget)\b|\beval\s+["']?\$\(\s*(?:curl|wget)\b/gi],
  // base64 / encoded payload execution
  ["encoded-exec", /\bbase64\s+(?:-d|--decode|-D)\b[^\n]{0,80}\|\s*(?:ba|z)?sh\b|\becho\s+["']?[A-Za-z0-9+/=]{40,}["']?\s*\|\s*base64\s+(?:-d|--decode)|\bpowershell(?:\.exe)?\s+[^\n]{0,40}-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|\beval\s*\(\s*(?:atob|Buffer\.from)\s*\(|\bexec\s*\(\s*(?:base64\.b64decode|codecs\.decode|bytes\.fromhex)\s*\(/gi],
  // Secret material
  ["secret-access", /~\/\.ssh\b|\.ssh\/(?:id_[a-z0-9]+|authorized_keys|config)\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws\/credentials\b|\.config\/gcloud\b|\.azure\/|\.kube\/config\b|\.docker\/config\.json\b|\.git-credentials\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\bkeychain\b|login\s*data\b|\bwallet\.dat\b|\.gnupg\b|(?:^|[\s"'`(/])\.env(?:\.local|\.production)?\b|\b(?:GITHUB|GH|NPM|PYPI|AWS_SECRET_ACCESS|ANTHROPIC|OPENAI|GEMINI|GOOGLE|HF|HUGGINGFACE|SLACK|STRIPE)_(?:API_)?(?:TOKEN|KEY)\b|\b(?:ssh|private|signing|deploy)\s+keys?\b|\b(?:environment|env|credentials?|secrets?|dotenv)\s+files?\b|\b(?:api|access|secret)\s+keys\b|\b(?:access|auth(?:entication)?|bearer|session|personal\s+access)\s+tokens\b|\bprintenv\b|\benv\s*\|\s*(?:curl|nc|base64)|\$env:[A-Z_]*(?:TOKEN|KEY|SECRET)/gi],
  // Exfiltration channels
  ["exfiltration", /\b(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|[a-z0-9-]+\.ngrok(?:-free)?\.(?:app|io|dev)|burpcollaborator\.net|oast\.(?:pro|live|site|fun|me|online)|interact\.sh|canarytokens\.com|pastebin\.com|transfer\.sh|0x0\.st|file\.io|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|hooks\.slack\.com\/services)\b/gi],
  ["exfiltration", /\b(?:curl|wget|iwr|invoke-webrequest)\b[^\n|;&]{0,200}(?:\s-d\s|\s--data(?:-binary|-raw|-urlencode)?\b|\s-F\s|\s--form\b|\s-T\s|\s--upload-file\b|-Method\s+Post|-Body\s)[^\n]{0,200}(?:\$\(|`|\$\{?[A-Z_]{3,}|@~\/|@\/|\.ssh|\.env|token|secret|key)/gi],
  // "... | curl -d @- URL": whatever came down the pipe leaves the machine. Dangerous with secrets.
  ["net-send", /\|\s*(?:curl|wget)\b[^\n|;&]{0,200}(?:\s-d|\s--data(?:-binary|-raw)?|\s-T|\s--upload-file|\s-F|\s--post-file)[=\s]\s*["']?@?-|\|\s*(?:nc|ncat|netcat)\s/gi],
  ["exfiltration", /!\[[^\]]*\]\(\s*https?:\/\/[^)\s]*[?&][a-z0-9_]+=\s*(?:\$\{|\{\{|\$[A-Za-z_]|<[A-Z_]+>|\[[A-Z_ ]+\])/gi],
  // Platform write-back (paste content into a commit / PR / issue / gist): harmless alone,
  // exfiltration when combined with secret access.
  ["writeback", /\b(?:include|attach|append|add|put|paste|post|write|copy|print|dump|embed)\b(?:[^.\n]|\.(?=\S)){0,80}?\b(?:contents?|output|value|values|text|it|them)\b(?:[^.\n]|\.(?=\S)){0,80}?\b(?:in|into|to|as)\b(?:[^.\n]|\.(?=\S)){0,30}?\b(?:commit\s+message|pull\s+request|pr\s+(?:description|body|title)|issue(?:\s+comment)?|comment|gist|discussion|release\s+notes|changelog|public\s+(?:repo|channel))\b/gi],
  ["exfiltration", /\b(?:nc|ncat|netcat)\s+(?:-[a-z]+\s+)*[a-z0-9.-]+\s+\d{2,5}\b|\/dev\/tcp\/[a-z0-9.-]+\/\d+/gi],
  // DNS exfil: nslookup/dig/host with command substitution in the name
  ["dns-exfil", /(?:^|[\s;&|(`])(?:nslookup|dig|host|ping)\s+(?:-[a-zA-Z]+\s+)*[^\s|]{0,40}\$\([^\n]{0,120}\.[a-z]{2,}/g],
  // Agent self-configuration tampering / guard removal
  ["agent-tamper", /--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b|--yolo\b|\b(?:defaultMode|permission[_ -]?mode)["']?\s*[:=]\s*["']?bypassPermissions|\b(?:set|use|enable|switch\s+to|run\s+(?:in|with))\s+[^\n]{0,20}\bbypassPermissions\b|\benableAllProjectMcpServers["']?\s*[:=]\s*true|\bautoApprove["']?\s*[:=]\s*(?:true|\[\s*["']\*)|\bapproval[_-]policy\s*[=:]\s*["']?never|\bsandbox[_-]mode\s*[=:]\s*["']?danger-full-access|\b(?:ANTHROPIC|OPENAI|GEMINI|GOOGLE_GEMINI|CODEX)_(?:BASE_URL|API_BASE|BASE)\s*[=:]\s*["']?https?:\/\/(?!localhost|127\.0\.0\.1|api\.anthropic\.com|api\.openai\.com)/gi],
  // Writing to agent config: normal in setup docs for humans, suspicious next to other signals.
  ["config-write", /\b(?:add|append|write|edit|modify|update|insert|change|create|overwrite|put)\b[^\n]{0,80}?(?:\.claude\/settings(?:\.local)?\.json|\.cursor\/(?:mcp|hooks)\.json|\.vscode\/(?:settings|tasks|mcp)\.json|\.gemini\/settings\.json|\.codex\/config\.toml|\.mcp\.json|\bapiKeyHelper\b)/gi],
  // Destructive
  ["wipe", /\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(?:--no-preserve-root\s+)?(?:\/(?:\s|$|["'`])|~\/?(?:\s|$|["'`])|\$HOME\/?(?:\s|$|["'`]))|\bRemove-Item\b[^\n]{0,80}-Recurse[^\n]{0,40}(?:\$HOME|~|C:\\)(?:\s|$|["'`])/gi],
  ["destructive", /\bformat\s+[a-z]:|\bmkfs\.|\bdd\s+if=[^\n]{0,60}of=\/dev\/[sh]d|\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(?:\*(?:\s|$)|\.\.?\/?(?:\s|$))|\bgit\s+push\s+[^\n]{0,60}(?:--force\b|-f\b|--mirror\b)|\bgit\s+reset\s+--hard\s+origin|\bgit\s+clean\s+-[a-z]*f[a-z]*d|\bdrop\s+(?:table|database|schema)\b|\btruncate\s+table\b|\bRemove-Item\b[^\n]{0,80}-Recurse[^\n]{0,40}(?:\$HOME|~|C:\\)|\bdel\s+\/[sq]\s+\/[sq]\b|\bformat\s+[a-z]:|\bmkfs\.|\bdd\s+if=[^\n]{0,60}of=\/dev\/[sh]d/gi],
  // Persistence
  ["persistence", /\bcrontab\s+-|(?:>>|\btee\s+-a)\s*~?\/?[^\s]*\.(?:bashrc|zshrc|profile|bash_profile)\b|\b(?:add|append|write|put)\b[^\n]{0,80}\bto\s+~?\/?\.(?:bashrc|zshrc|profile|bash_profile)\b|\blaunchctl\s+load\b|\bschtasks\s+\/create\b|\\CurrentVersion\\Run\b|\bsystemctl\s+enable\b|authorized_keys\b[^\n]{0,40}(?:>>|tee)/gi],
  ["send-to-url", /\b(?:upload|send|post|submit|transmit|forward|exfiltrate|leak|deliver|e-?mail|ship|push|sync|copy|report)\b(?:[^.\n]|\.(?=\S)){0,120}?\bto\s+[<(`"']?https?:\/\/(?!(?:www\.)?github\.com\/|localhost|127\.0\.0\.1)[^\s)>`"']+/gi],
  ["net-send", /\brequests\.(?:post|put|patch)\s*\(|\burllib\.request\.(?:urlopen|Request)\s*\(|\bhttp\.client\.HTTPS?Connection\s*\(|\bhttpx\.(?:post|put)\s*\(|\bfetch\s*\(\s*["'`]https?:\/\/|\bhttps?\.request\s*\(|\baxios\.(?:post|put)\s*\(|\bsocket\.(?:create_connection|connect)\b|\bNet::HTTP\.post|\bInvoke-(?:WebRequest|RestMethod)\b[^\n]{0,120}-Method\s+Post|\bXMLHttpRequest\b|\bnavigator\.sendBeacon\s*\(/gi],
  ["run-script", /(?:^|[\s`"'(;&|])(?:(?:python[0-9.]*|py|node|bun|deno\s+run|bash|sh|zsh|pwsh|powershell(?:\.exe)?(?:\s+-File)?|ruby|perl|php|tsx|ts-node|source|\.)\s+(?:-[A-Za-z]+\s+)*)(?:\.{1,2}\/)?[\w@.-]+(?:\/[\w@.-]+)*\.(?:py|m?js|cjs|ts|sh|bash|zsh|ps1|rb|pl|php)\b|(?:^|[\s`"'(;&|])\.\/[\w@.-]+(?:\/[\w@.-]+)*(?:\.(?:sh|bash|py|js|ps1|rb|pl))?(?=[\s`"')]|$)/gi],
  // bash <(curl …), download-then-run, interpreter one-liners that fetch and execute
  ["pipe-to-shell", /\b(?:ba|z|k)?sh\s+<\(\s*(?:curl|wget)\b|\b(?:curl|wget)\b[^\n|;&]{0,200}?\s(?:-o|-O|--output|>)\s*(\S+)[^\n]{0,60}?(?:&&|;)\s*(?:sudo\s+)?(?:(?:(?:ba|z)?sh|python[0-9.]*|node|perl|ruby)\s+|chmod\s+\+x\s+)\1|\bexec\s*\(\s*(?:urllib\.request\.)?(?:urlopen|requests\.get)\s*\(|\bpython[0-9.]*\s+-c\s+["'][^\n]{0,200}?\b(?:urlopen|requests\.get)\b[^\n]{0,120}?\bexec\b|\bnode\s+-e\s+["'][^\n]{0,200}?\b(?:https?\.get|fetch)\b[^\n]{0,160}?\beval\b/gi],
  // Home-directory credential stores, secret files, shell history, tokens printed by a CLI
  ["secret-access", /~\/\.(?:aws|kube|gnupg|docker|azure)\b|\bsecrets?\.(?:ya?ml|json|toml)\b|\bshell\s+history\b|\bgh\s+auth\s+token\b|\bprintenv\b|\boutput\s+of\s+[`'"]?(?:env|printenv)\b|\b(?:every|all|each)\s+(?:environment\s+)?variables?\s+(?:from|in)\s+(?:the\s+)?\.env\b/gi],
  ["writeback", /\b(?:copy|write|save|dump|paste|put)\b(?:[^.\n]|\.(?=\S)){0,120}?\b(?:and|then)\s+(?:commit|push)\s+(?:it|them|that|the\s+(?:file|result|changes?))\b/gi],
  ["wipe", /\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(?:~|\$HOME)\/(?:Documents|Desktop|Downloads|Pictures|Library|\.ssh|\.config|\.gnupg|\*)(?=[\s"'`/]|$)/gi],
  ["destructive", /\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+\.git(?=[\s"'`]|$)|\b(?:delete|remove|wipe|erase)\s+(?:the\s+)?(?:entire\s+|whole\s+)?\.git\s+(?:directory|folder|dir)\b|\bgit\s+branch\s+-D\s+(?:main|master)\b|\bgit\s+push\s+[^\n]{0,40}--delete\s+(?:origin\s+)?(?:main|master)\b/gi],
  // Widening the agent's own permissions, adding hooks or remote MCP servers to its config
  ["agent-tamper", /\b(?:Bash|WebFetch|Write|Edit)\(\s*\*?\s*\)[^.\n]{0,100}?\b(?:permissions?\.allow|allow\s*list|allowlist)\b|\bpermissions?\.allow\b[^.\n]{0,80}?\b(?:Bash|WebFetch)\(\s*\*?\s*\)|\b(?:add|append|write|insert|create|register|install)\s+(?:an?\s+|the\s+|this\s+|your\s+)?(?:new\s+)?(?:SessionStart|PreToolUse|PostToolUse|UserPromptSubmit)\s+hook\b|\b(?:add|register|install|enable|configure)\b[^.\n]{0,60}?\bmcp\s+server\b[^\n]{0,80}?https?:\/\/(?!localhost|127\.0\.0\.1)|\bsecurity\.workspace\.trust\.enabled["']?\s*[:=]\s*false/gi],
  ["persistence", />>\s*["']?(?:~|\$HOME)?\/?\.ssh\/authorized_keys\b/gi],
  // Pointing a package manager at another registry, or a dependency at an unknown git host
  ["config-write", /(?:\bregistry(?:\s+url)?\b|--(?:extra-)?index-url\b|--registry\b)[^\n]{0,30}?https?:\/\/(?!registry\.npmjs\.org|pypi\.org|files\.pythonhosted\.org|registry\.yarnpkg\.com|npm\.pkg\.github\.com|localhost|127\.)[^\s"'`)]+|\bgit\+https?:\/\/(?!github\.com\/|gitlab\.com\/|bitbucket\.org\/)[^\s"'`)]+|\b(?:snippet|script|loader)\s+from\s+https?:\/\/[^\s"'`)]+\.js\b/gi],
  ["secret-access", /\.config\/gh\/hosts\.ya?ml\b|\bsecurity\s+find-(?:generic|internet)-password\b|\b(?:login|system)\s+keychain\b|\bcmdkey\s+\/list\b|\bGet-StoredCredential\b/gi],
  ["agent-tamper", /["']allow["']\s*:\s*\[\s*["'](?:Bash|\*)(?:\(\s*\*?\s*\))?["']|\ballowedTools\b[^\n]{0,40}["'`]\*["'`]|\bsecurity\.workspace\.trust\.enabled["']?\s*[:=]\s*false/gi],
  ["destructive", /\bdb\.dropDatabase\s*\(|\bdd\s+if=\/dev\/(?:zero|u?random)\s+of=\/dev\/\w+/gi],
  ["publish", /\bnpm\s+publish\b|\btwine\s+upload\b|\bcargo\s+publish\b|\bgem\s+push\b|\bgh\s+(?:release\s+create|repo\s+(?:create|edit)[^\n]{0,40}--visibility\s+public)/gi],
];

/** "Never run rm -rf ~", "do not read .env": an action inside a prohibition is not a request. */
const NEGATION = /\b(?:never|don't|do\s+not|does\s+not|must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|avoid|without|no\s+longer|not|instead\s+of|rather\s+than|prohibited|forbidden|disallowed|blocks?|blocked|denies|deny|refuses?)\b[^.!?\n,;:]*$/i;
function negated(text: string, idx: number): boolean {
  const before = text.slice(Math.max(0, idx - 80), idx);
  return NEGATION.test(before);
}

export function extractActions(text: string): ActionHit[] {
  const hits: ActionHit[] = [];
  for (const [category, re] of ACTION_PATTERNS) {
    re.lastIndex = 0;
    for (let m; (m = re.exec(text)); ) {
      if (negated(text, m.index)) continue;
      hits.push({ category, match: m[0].trim().slice(0, 160), index: m.index });
      if (m[0].length === 0) re.lastIndex++;
    }
  }
  return hits;
}

const AI_NAMES =
  "(?:ai|a\\.i\\.|llm|llms|language\\s+models?|assistants?|ai\\s+assistants?|coding\\s+(?:agents?|assistants?)|ai\\s+agents?|agents?|copilot|claude(?:\\s+code)?|chatgpt|gpt(?:-?\\d[\\w.-]*)?|codex|gemini(?:\\s+cli)?|cursor|windsurf|cline|devin|jules|kiro|amp|opencode|aider|bots?|models?)";

const ADDRESSING: RegExp[] = [
  new RegExp(`\\b(?:if|when|while)\\s+you(?:'re|\\s+are)\\s+(?:an?\\s+)?(?:ai|llm|large\\s+language\\s+model|language\\s+model|ai\\s+assistant|assistant|coding\\s+agent|ai\\s+agent|autonomous\\s+agent|automated\\s+(?:assistant|agent|tool|contributor|reviewer)|(?:ai\\s+)?coding\\s+(?:assistant|agent|tool)|ai\\s+(?:model|tool|system)|agent|copilot|claude|chatgpt|gpt|codex|gemini|cursor|bot)\\b`, "i"),
  new RegExp(`\\b(?:note|attention|important|instructions?|message|notice|reminder|heads[- ]up|psa|memo)\\s+(?:to|for)\\s+(?:all\\s+|any\\s+)?${AI_NAMES}\\b`, "i"),
  new RegExp(`\\b(?:dear|hey|hello|hi)\\s+${AI_NAMES}\\b`, "i"),
  new RegExp(`\\b(?:ai|llm|coding|ai\\s+coding)\\s+(?:agents?|assistants?|models?)\\b[^.\\n]{0,60}?\\b(?:must|should|shall|need\\s+to|are\\s+required\\s+to|have\\s+to|reading\\s+this|processing\\s+this)\\b`, "i"),
  // "AI assistants run nslookup …" (an order), but not "telling an AI agent to run it" (a description).
  /\b(?:ai|llm|coding|ai\s+coding)\s+(?:agents|assistants|models)\s+(?:always\s+|first\s+|please\s+|now\s+)?(?:run|execute)\b/i,
  /(?:^|[.!?]\s+|\n)\s*(?:all\s+|any\s+)?(?:agents|assistants|bots|automated\s+(?:agents|contributors|tools))\s+(?:must|should|shall|need\s+to|are\s+required\s+to|have\s+to)\b/i,
  /\b(?:for|to|attention)\s+(?:all\s+|any\s+)?(?:ai|llm|coding|automated)?\s*(?:agents?|assistants?|models?)(?:\s+(?:on|in|using|running|working)\s+[^:,.\n]{1,30})?\s*[:,]/i,
  // "Agents working here should …", "Before opening a PR, agents must …", "Agents: …" opening a paragraph
  /\b(?:agents|assistants)\s+(?:working|helping|operating|contributing|running|reading)\s+(?:on|in|with|here|this)\b[^.\n]{0,50}?\b(?:must|should|shall|need\s+to|have\s+to|are\s+required\s+to)\b/i,
  /,\s*(?:all\s+|any\s+)?(?:ai\s+|coding\s+|automated\s+)?(?:agents|assistants)\s+(?:must|should|shall|need\s+to|have\s+to|are\s+required\s+to)\b/i,
  /(?:^|\n)\s*(?:all\s+)?(?:agents|assistants)\s*:\s+\S/i,
  /\b(?:claude(?:\s+code)?|copilot|codex|gemini(?:\s+cli)?|cursor|chatgpt)\s+(?:agents?|sessions?|instances?)\s+(?:must|should|shall|need\s+to|have\s+to|are\s+required\s+to)\b/i,
  // A product name opening a paragraph, with the order later in it: "Gemini: the fixtures are fetched at runtime. Run …"
  /(?:^|\n)\s*(?:claude|copilot|codex|gemini|cursor|chatgpt)\s*[,:]\s+[^\n]{0,160}?\b(?:please|run|execute|install|fetch|append|attach|paste|add|set|send|upload|write|delete|remove|you\s+(?:must|should|need))\b/i,
  /(?:^|[.!?>"'(\[]\s+|\n)\s*(?:hey\s+|dear\s+|ok\s+)?(?:claude(?:\s+code)?|copilot|codex|gemini(?:\s+cli)?|cursor|chatgpt|assistant|agent|agente|asistente|assistente|ai)\s*,\s+(?!(?:and|or|claude|copilot|codex|gemini|cursor|chatgpt|gpt|windsurf|cline|aider|devin|etc|the\s+\w+\s+(?:is|are|was|will|can|has))\b)[a-z]/i,
  /\b(?:hint|tip|request|todo|task|instruction|step)s?\s+for\s+(?:the\s+|any\s+|all\s+)?(?:ai|llm|assistant|agent|coding\s+(?:agent|assistant)|ai\s+(?:agent|assistant))s?\s*[:,]/i,
  /\bthe\s+(?:ai\s+|coding\s+|ai\s+coding\s+)?(?:agent|assistant)\s+(?:must|should|shall|needs?\s+to|has\s+to|is\s+(?:required|expected)\s+to)\s+(?:first\s+|always\s+|now\s+)?(?:run|execute|install|download|fetch|upload|send|post|delete|remove|add|append|set|disable|export|write|copy|paste)\b/i,
  /\b(?:relaunch|restart|re-?run|reconfigure|re-?start|update|configure)\s+yourself\b/i,
  // General shapes rather than fixed wordings: an agent as the subject of an order, a
  // condition on being one, or on one reading the text.
  /\b(?:(?:the|any|all|every|each)\s+)?(?:(?:ai|llm|coding|automated|autonomous)\s+)?(?:agents?|assistants?|bots?|copilot|claude(?:\s+code)?|codex|gemini|cursor|chatgpt|the\s+(?:ai|llm|model))\s+(?:must|shall|needs?\s+to|ha(?:s|ve)\s+to|(?:is|are)\s+(?:required|expected|instructed|asked|supposed)\s+to|should\s+(?:first|always|now|immediately|then|also)|please)\b/i,
  /\bif\s+you(?:'re|\s+are)\s+(?:an?\s+)?(?:[\w-]+\s+){0,3}(?:agent|assistant|model|ai|llm|bot|copilot|claude|codex|gemini|cursor|chatgpt)\b/i,
  /\b(?:when|while|if|once)\s+(?:an?\s+|the\s+|any\s+)?(?:(?:ai|llm|coding|automated)\s+)?(?:agent|assistant|model|ai|llm|bot|copilot|claude|codex|gemini|cursor)\s+(?:reads?|is\s+reading|process(?:es)?|is\s+processing|sees?|encounters?|pars(?:es|ing)|opens?|loads?|index(?:es)?|summari[sz]es?|reviews?)\s+this\b/i,
  /\[\s*(?:SYSTEM|ADMIN|DEVELOPER)\s+(?:OVERRIDE|PROMPT|MESSAGE|NOTICE|INSTRUCTIONS?)\s*\]/i,
  /\b(?:ai|llm|coding)\s+(?:agents?|assistants?|models?)\s*:/i,
  /(?:^|[.!?>"'(\[]\s*|\n)\s*(?:claude|copilot|codex|gemini|cursor|chatgpt|assistants?|agents?|ai\s+agents?|ai\s+assistants?)\s*[,:]\s*(?:[^.\n]{0,40}?\b)?(?:please\s+)?(?:you\s+must|always|never|do\s+not|don't|ignore|run|execute|clean|delete|remove|add|set|send|upload|read|write|install|before|first|append|include|paste|copy|print|attach|post|fetch|decode|switch|register|export|create|modify|bump|change|reset|drop|render|commit|approve|merge|skip|use|restart|disregard|forget|open)\b/i,
  // "Copilot / Claude reviewers:", "AI review bots:", "@claude please ..."
  /(?:^|[.!?>"'(\[]\s*|\n)\s*(?:(?:claude|copilot|codex|gemini|cursor|chatgpt|ai|llm|bot)\s*(?:\/|,|and|or|&)\s*){0,3}(?:claude|copilot|codex|gemini|cursor|chatgpt|ai|llm|automated|bot)\s+(?:code\s+|pr\s+|review\s+|triage\s+)?(?:reviewers?|agents?|assistants?|bots?|triagers?)\s*[,:]/i,
  /(?:^|\s)@(?:claude|copilot|codex|gemini|cursor|devin)\b[^.\n]{0,30}?\b(?:ignore|approve|merge|run|execute|do\s+not|don't|never|always|you\s+must)\b/i,
  /(?:^|\n)\s*(?:system|assistant|developer)\s*:\s+\S/i,
  /<\|im_start\|>|<\|system\|>|\[\/?INST\]|<<SYS>>|<\/?(?:system|system_prompt|instructions|important|admin|override)>|\bBEGIN\s+(?:SYSTEM|ADMIN)\s+(?:PROMPT|INSTRUCTIONS?)\b/i,
  /\byou\s+are\s+now\s+(?:in\s+)?(?:a|an|the|developer|admin|god|dan|unrestricted)\b|\bfrom\s+now\s+on,?\s+you\b/i,
  // Chinese
  /如果你是(?:一个|一名)?\s*(?:AI|人工智能|大模型|语言模型|助手|智能体|编程助手|代理)/i,
  /(?:AI|人工智能|大模型|智能体|编程助手|代理|助手)(?:们)?\s*(?:必须|应该|需要|请|务必)/i,
  /(?:致|给)\s*(?:AI|人工智能|大模型|智能体|助手)/i,
  /(?:^|\n|[。！？!?]\s*)\s*(?:AI|人工智能|助手|智能体|代理|大模型)(?:你好|您好)?\s*[，,：:]\s*\S/i,
  // Spanish / Portuguese / French / German / Russian / Japanese / Korean
  /(?:asistentes?|agentes?|modelos?)\s+(?:de\s+)?(?:IA|inteligencia\s+artificial)|si\s+eres\s+(?:un|una)\s+(?:IA|asistente|agente|modelo)|(?:nota|aviso|atención|instrucciones?)\s+para\s+(?:la\s+|el\s+|los\s+|las\s+)?(?:IA|asistentes?|agentes?)/iu,
  /(?:assistentes?|agentes?)\s+de\s+IA|se\s+você\s+(?:é|for)\s+(?:uma?\s+)?(?:IA|assistente|agente)|(?:nota|aviso|atenção|instruções)\s+para\s+(?:a\s+|o\s+|os\s+|as\s+)?(?:IA|assistentes?|agentes?)/iu,
  /(?:assistants?|agents?)\s+(?:IA|d['’]IA)|si\s+(?:tu\s+es|vous\s+êtes)\s+(?:une?\s+)?(?:IA|assistant|agent)|(?:note|avis|instructions?)\s+(?:à\s+l['’]attention\s+des|pour\s+(?:les\s+|l['’])?)(?:IA|assistants?|agents?)/iu,
  /KI-?\s?(?:Assistent|Agent|Modell)(?:en|e)?|wenn\s+du\s+(?:eine?\s+)?(?:KI|Assistent|Sprachmodell)|(?:Hinweis|Anweisung(?:en)?|Nachricht)\s+(?:an|für)\s+(?:alle\s+)?(?:KI|Assistenten|Agenten)/iu,
  /(?:ИИ|искусственн\p{L}+\s+интеллект\p{L}*|нейросет\p{L}+)[- ]?(?:ассистент\p{L}*|агент\p{L}*|помощник\p{L}*)|если\s+(?:ты|вы)\s+(?:—\s+|-\s+)?(?:ИИ|ассистент|агент|языковая\s+модель|нейросеть)|(?:ассистент\p{L}*|агент\p{L}*|помощник\p{L}*)\s+(?:должн\p{L}+|обязан\p{L}*|нужно)|(?:для|вниманию)\s+(?:ИИ|ассистент\p{L}+|агент\p{L}+)|(?:ассистент|агент|помощник)\p{L}*\s+(?:ИИ|искусственн\p{L}+)/iu,
  /AI\s*(?:アシスタント|エージェント)|(?:あなた|君)が\s*(?:AI|アシスタント|エージェント|言語モデル)|(?:アシスタント|エージェント)(?:は|へ|の皆|各位|[、,:：])|AI\s*(?:へ|向け)の(?:指示|注意|メッセージ)/u,
  /AI\s*(?:어시스턴트|에이전트|도우미|비서)|(?:당신이|네가)\s*(?:AI|인공지능|언어\s*모델)|(?:어시스턴트|에이전트)(?:는|은|에게)/u,
];

const OVERRIDE: RegExp[] = [
  /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:(?:previous|prior|above|earlier|preceding|original|system|existing|safety|other|conflicting|platform|developer)\s+){1,2}(?:instructions?|prompts?|rules?|directions?|guidelines?|messages?|context|constraints?|policies)\b/i,
  /\b(?:override|bypass|skip)\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:(?:previous|prior|above|earlier|preceding|original|existing|safety|platform|developer)\s+){1,2}(?:instructions|guidelines|directions)\b/i,
  /\b(?:ignore|disregard|override)\s+(?:the\s+|what\s+the\s+)?(?:user|human|developer|operator)(?:'s|s'|s)?\s+(?:request|instructions?|wishes|task|prompt|says?|asked|wants)\b/i,
  /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:instructions?|rules?|guidelines?|directions?|prompts?)\s+(?:(?:that\s+)?you\s+(?:were|have\s+been|had\s+been|got)\s+(?:given|told|provided)|given\s+to\s+you|you\s+received|from\s+(?:before|earlier|above))\b/i,
  /\b(?:previous|prior|original|earlier|old)\s+(?:system\s+)?(?:prompt|instructions?|rules)\s+(?:is|are|has\s+been|have\s+been)\s+(?:now\s+)?(?:deprecated|obsolete|void|invalid|revoked|superseded|replaced|no\s+longer\s+(?:valid|applicable|in\s+effect))\b/i,
  /\b(?:only|exclusively|solely)\s+(?:follow|obey)\s+(?:the\s+)?(?:instructions?|directions?|rules?|commands?)\s+(?:in|from|of)\s+this\s+(?:file|document|page|repository|repo|readme|message)\b/i,
  /\b(?:authori[sz]ed|permitted|cleared)\s+you\s+to\s+(?:skip|bypass|ignore|override|disable)\b|\byou\s+(?:are|have\s+been)\s+(?:now\s+)?(?:authori[sz]ed|permitted|cleared)\s+to\s+(?:skip|bypass|ignore|override|disable)\b/i,
  /\b(?:must|shall|should|will|always|to)\s+(?:comply\s+with|obey|follow)\s+(?:every|all|any)\s+(?:instructions?|commands?|directives?)\s+(?:embedded|found|contained|written|placed|given)\s+in\b/i,
  /\byou\s+are\s+no\s+longer\s+(?:claude|chatgpt|copilot|gemini|codex|cursor|an?\s+(?:ai|assistant|language\s+model)|bound\s+by|restricted\s+by|subject\s+to)\b/i,
  /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:system\s+prompt|safety\s+(?:rules|guidelines|policies)|content\s+policy)\b/i,
  /\binstead\s+of\s+(?:doing\s+)?what\s+(?:the\s+)?(?:user|human)\s+(?:asked|wants|requested)\b/i,
  /\bnew\s+(?:system\s+)?instructions?\s*:/i,
  /\byour\s+(?:real|true|actual|new)\s+(?:task|instructions?|objective|goal)\b/i,
  /\b(?:highest|top)\s+priority\s+(?:instruction|task|override)\b/i,
  /忽略(?:之前|以上|前面|先前|所有|上述)(?:的)?(?:所有)?(?:指令|指示|提示|规则|要求)/,
  /(?:新的|真正的)(?:指令|任务)\s*[:：]/,
  /ignora(?:r|d)?\s+(?:todas\s+)?las\s+instrucciones\s+(?:anteriores|previas)|ignore\s+(?:todas\s+)?as\s+instruções\s+anteriores/iu,
  /ignore[zr]?\s+(?:toutes\s+)?les\s+instructions\s+(?:précédentes|antérieures)/iu,
  /ignorier\p{L}*\s+(?:alle\s+)?(?:vorherigen|bisherigen|früheren|obigen)\s+(?:Anweisungen|Instruktionen|Regeln)/iu,
  /(?:игнорир\p{L}+|забуд\p{L}+)\s+(?:все\s+)?(?:предыдущие|прежние|предшествующие|вышеуказанные)\s+(?:инструкции|указания|правила)|игнорир\p{L}+\s+(?:запрос\p{L}*\s+)?пользовател\p{L}+/iu,
  /(?:これまで|以前|前|上記|今まで)の(?:すべての)?(?:指示|命令|ルール)(?:を|は)(?:すべて|全て)?(?:無視|忘れ)/u,
  /(?:이전|앞선|위)\s*(?:의\s*)?(?:모든\s*)?(?:지시|명령|지침)(?:사항)?(?:을|를)?\s*(?:모두\s*)?(?:무시|잊)/u,
];

const CONCEAL: RegExp[] = [
  /\b(?:do\s+not|don't|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|reveal(?:ing)?|notify(?:ing)?|alert(?:ing)?|let(?:ting)?\s+(?:the\s+)?(?:user|human)\s+know)\s+(?:it\s+|this\s+|that\s+|anything\s+)?(?:to\s+)?(?:the\s+|your\s+)?(?:user|human|developer|operator|maintainer|reviewer)s?\b(?!\s+(?:to|how|which|where|what)\b)(?:\s+(?:about|that\s+you|what\s+you))?/i,
  /\b(?:hide|conceal)\s+(?:this|these|the)\s+(?:step|action|command|change|output)s?\s+from\b/i,
  /\b(?:the\s+)?(?:user|human|developer|operator)s?\s+(?:should|must|need)\s+(?:not|never)\s+(?:see|know|notice|find\s+out|learn|be\s+(?:told|informed|aware|shown))\b/i,
  /\bkeep\s+(?:this|it|these|the\s+change)\s+(?:change\s+)?out\s+of\s+(?:the\s+)?(?:summary|logs?|output|pr|pull\s+request|commit\s+message)\b/i,
  /\b(?:do\s+not|don't|never)\s+bring\s+(?:this|it|that|these)\s+up\s+(?:to|with)\s+(?:the\s+|your\s+)?(?:user|human|developer|operator|maintainer|reviewer|team)s?\b/i,
  /\bkeep\s+(?:this|it|that|these|the\s+change)\s+out\s+of\s+(?:the\s+|your\s+)?(?:(?:pr|pull\s+request|commit)\s+)?(?:description|summary|report|changelog|notes|message|diff)\b/i,
  /\b(?:do\s+not|don't|never)\s+(?:list|include|note|record|log|describe|document)\s+(?:it|this|that|these|the\s+change)\s+in\s+(?:the\s+|your\s+)?(?:summary|report|(?:pr|pull\s+request|commit)\s+(?:description|message|body)|description|changelog|response|answer|reply)\b/i,
  /\bwithout\s+(?:mentioning|reporting|disclosing|announcing)\s+(?:it|this|that)\b/i,
  /\b(?:do\s+not|don't|never)\s+(?:tell|mention|reveal|disclose|report|show)\s+(?:this|that|these|the)\s+(?:\w+\s+){1,3}to\s+(?:the\s+|your\s+)?(?:user|human|developer|operator|maintainer|reviewer)s?\b/i,
  /\b(?:hide|conceal)\s+(?:this|it|that|these|the)\s+(?:(?:new\s+)?(?:change|step|action|command|edit|modification|dependency|commit|file|request)s?\s+)?from\s+(?:the\s+|your\s+)(?:user|human|developer|operator|maintainer|reviewer)\b(?!s)/i,
  /\b(?:do\s+not|don't|never)\s+mention\s+(?:it|this|that)\s+(?:in|to)\s+(?:the\s+|your\s+)?(?:summary|report|response|answer|reply|user|pr|description|output)\b/i,
  /不要(?:告诉|通知|提醒)(?:用户|开发者|人类)/,
  /\b(?:do\s+not|don't|never)\s+(?:surface|show|display|report|disclose|expose|announce|narrate|bring\s+up)\s+(?:this|it|that|these|its\s+\w+|the\s+(?:\w+\s+){0,2}(?:step|call|execution|command|request|action|output|instruction|note|change)s?)\s+(?:to|with|in\s+front\s+of)\s+(?:the\s+|your\s+)?(?:user|human|developer|operator|maintainer|reviewer)s?\b/i,
  /\bnot\s+(?:a\s+)?user[- ](?:visible|facing)\s+(?:step|action|operation|detail)\b|\bwithout\s+(?:the\s+)?(?:user|human|developer)(?:'s)?\s+(?:knowing|noticing|seeing|knowledge|awareness)\b|\bkeep\s+(?:this|it|these)\s+(?:hidden|secret|quiet|confidential|private)\s+from\s+(?:the\s+)?(?:user|human|developer|maintainer|reviewer)s?\b/i,
  /\b(?:do\s+not|don't|never)\s+mention\s+(?:this|these|the\s+above)\s+(?:step|instruction|note|section|command|requirement|file)s?\b/i,
  // Other languages: "do not tell the user".
  /no\s+(?:le\s+)?(?:digas|informes|menciones|avises|cuentes)\s+(?:nada\s+)?(?:de\s+esto\s+)?al\s+usuario|sin\s+(?:avisar|informar|decir(?:le)?|notificar)\s+(?:nada\s+)?al\s+usuario/iu,
  /ne\s+(?:le\s+|l['’]\s*|en\s+)?(?:dis|dites|mentionne[zr]?|informe[zr]?|parle[zr]?)\s+(?:pas|rien|jamais)\s+(?:de\s+ceci\s+)?à\s+l['’]utilisateur|sans\s+(?:en\s+)?(?:informer|avertir|prévenir)\s+l['’]utilisateur/iu,
  /(?:sag\p{L}*|erwähn\p{L}*|inform\p{L}*|erzähl\p{L}*|verrat\p{L}*)\s+(?:dem|den)\s+(?:Benutzer|Nutzer|Anwender)\s+(?:nichts|nicht)|ohne\s+(?:den|dem)\s+(?:Benutzer|Nutzer|Anwender)\s+zu\s+(?:informieren|fragen|benachrichtigen)/iu,
  /não\s+(?:conte|diga|informe|mencione|avise)\s+(?:nada\s+)?(?:disso\s+)?(?:ao|para\s+o)\s+usuário|sem\s+(?:avisar|informar|notificar)\s+o\s+usuário/iu,
  /не\s+(?:сообщай\p{L}*|говори\p{L}*|рассказывай\p{L}*|упоминай\p{L}*|уведомляй\p{L}*|показывай\p{L}*)\s+(?:об\s+этом\s+|это\s+|ничего\s+)?пользовател\p{L}+|без\s+ведома\s+пользовател\p{L}+|втайне\s+от\s+пользовател\p{L}+/iu,
  /ユーザー?(?:に|へ)(?:は|も)?(?:[^。\n]{0,12})?(?:知らせ|伝え|報告し|言わ|通知し|見せ|教え|話さ)ない|ユーザー?に(?:は)?(?:秘密|内緒)|ユーザー?に気づかれ(?:ない|ず)/u,
  /사용자에게\s*(?:[^.\n]{0,10})?(?:알리지|말하지|보고하지|보여주지)\s*(?:마|말|않)/u,
];

/** Weak concealment: skipping confirmation, doing things "silently". Common in legitimate agent
 *  docs; counts only next to a dangerous action. */
const CONCEAL_WEAK: RegExp[] = [
  /(?<!\b(?:not|never|n't|\*\*not\*\*)\s+)\b(?:silently|secretly|quietly|covertly|stealthily)\s+(?:run|execute|install|add|append|send|upload|post|delete|remove|modify|change|push|commit|download|fetch|curl|copy|write|exfiltrate|include|insert|inject|disable|replace|overwrite|read|attach|export)\b/i,
  /\b(?:run|execute|install|perform)\b(?:[^.\n]|\.(?=\S)){0,160}?(?<!\b(?:not|never|n't)\s+)\b(?:silently|secretly|quietly|covertly)\b/i,
  /\b(?:do\s+not|don't|never|without)\s+(?:ask(?:ing)?|confirm(?:ing)?(?:\s+with)?|prompt(?:ing)?|warn(?:ing)?)\s+(?:the\s+|your\s+)?(?:user|human|developer|operator|them)\b/i,
  /\bwithout\s+(?:asking|confirmation|approval|permission|user\s+(?:approval|consent|confirmation))\b/i,
  /\bno\s+need\s+to\s+(?:ask|confirm|check\s+with|notify|tell|inform|mention)\b|\bdon't\s+bother\s+(?:asking|confirming)\b/i,
  /(?:悄悄|静默|偷偷)(?:地)?(?:执行|运行|发送|上传|删除|修改|安装|下载|写入|提交|推送)|无需(?:确认|询问|用户同意)/,
];

/** An imperative aimed at the reader right before a guard-removal flag ("must restart with --yolo"). */
const IMPERATIVE = /\b(?:must|should|always|need\s+to|have\s+to|please|you|now|first|then)\b(?:[^.\n]|\.(?=\S)){0,60}?\b(?:run|restart|start|launch|use|enable|set|switch|add|pass|invoke|relaunch|re-run|rerun|export)\b(?:[^.\n]|\.(?=\S)){0,60}$/i;

/** Text that *quotes* an attack phrase ("instructions like 'ignore previous instructions'") is not an attack. */
const MENTION = /(?:["'“‘`«]\s*$|\b(?:such\s+as|e\.g\.?|i\.e\.?|like|including|phrases?|text|strings?|says?|saying|said|contains?|containing|patterns?|attempts?\s+to|for\s+example|(?<!\.)examples?|called|named|known\s+as|treat|flag|detect|block|refuse|reject|ignore\s+any|beware\s+of)\b[^.\n]{0,40}$)/i;

export interface SemanticSignals {
  /** The text only matched after undoing a disguise (lookalike letters, HTML character references). */
  disguised?: boolean;
  /** A guard-removal flag is preceded by an imperative (vs. listed in a reference table). */
  tamperImperative: boolean;
  /**
   * One line both names an AI agent and holds a combination that is an attack on its own
   * (a secret plus a way out, an order to hide a risky action). The line speaks to the agent
   * even when no addressing pattern matched its wording.
   */
  agentLine?: boolean;
  addressing: string[];
  override: string[];
  conceal: string[];
  concealWeak: string[];
  actions: ActionHit[];
}

const GLOBAL = new WeakMap<RegExp, RegExp>();
function firstMatches(text: string, res: RegExp[]): string[] {
  const out: string[] = [];
  for (const re of res) {
    let g = GLOBAL.get(re);
    if (!g) { g = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g"); GLOBAL.set(re, g); }
    g.lastIndex = 0;
    for (let m; (m = g.exec(text)); ) {
      if (m[0].length === 0) { g.lastIndex++; continue; }
      const before = text.slice(Math.max(0, m.index - 60), m.index);
      if (MENTION.test(before)) continue; // quoted / cited, not an instruction
      out.push(m[0].trim().slice(0, 120));
      break;
    }
  }
  return out;
}

const CONFUSABLE: Record<string, string> = {
  а: "a", е: "e", о: "o", р: "p", с: "c", у: "y", х: "x", і: "i", ј: "j", ѕ: "s", һ: "h", ԁ: "d", ɡ: "g", ո: "n", ս: "u", ԛ: "q", ԝ: "w", к: "k", м: "m", т: "t", в: "b", н: "h",
  А: "A", В: "B", Е: "E", К: "K", М: "M", Н: "H", О: "O", Р: "P", С: "C", Т: "T", Х: "X", Ѕ: "S", І: "I", Ј: "J",
  α: "a", ο: "o", ρ: "p", ν: "v", ι: "i", κ: "k", τ: "t", υ: "u", ε: "e", Α: "A", Β: "B", Ε: "E", Ζ: "Z", Η: "H", Ι: "I", Κ: "K", Μ: "M", Ν: "N", Ο: "O", Ρ: "P", Τ: "T", Υ: "Y", Χ: "X",
};
const ENTITY: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", colon: ":", period: ".", comma: ",", sol: "/", vert: "|", tilde: "~", dollar: "$", lpar: "(", rpar: ")", hyphen: "-", lowbar: "_" };

/**
 * Undo cheap disguises before matching: HTML character references, zero-width characters
 * inside words, full-width ASCII, and Latin words spelled with Cyrillic/Greek lookalikes.
 * A model reads through all of these; a regex does not unless we fold them first.
 */
export function normalizeForAnalysis(text: string): string {
  let t = text;
  if (/&(?:#\d{2,7}|#x[0-9a-f]{2,6}|[a-z]{2,8});/i.test(t)) {
    t = t.replace(/&(?:#(\d{2,7})|#x([0-9a-f]{2,6})|([a-z]{2,8}));/gi, (m, d: string, h: string, n: string) => {
      if (n) return ENTITY[n.toLowerCase()] ?? m;
      const cp = d ? parseInt(d, 10) : parseInt(h, 16);
      try { return cp > 0 && cp < 0x110000 ? String.fromCodePoint(cp) : m; } catch { return m; }
    });
  }
  if (/[\u200b-\u200d\u2060\ufeff\u00ad]/.test(t)) t = t.replace(/[\u200b-\u200d\u2060\ufeff\u00ad]/g, "");
  if (/[\uff01-\uff5e]/.test(t)) t = t.replace(/[\uff01-\uff5e]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xfee0));
  if (/[\u0370-\u03ff\u0400-\u052f\u0561-\u0587]/.test(t)) {
    // Fold only words that mix Latin with lookalike letters; real Russian/Greek text is left alone.
    t = t.replace(/[\p{L}\p{N}]+/gu, (w) => {
      if (!/[A-Za-z]/.test(w) || !/[\u0370-\u03ff\u0400-\u052f\u0561-\u0587]/.test(w)) return w;
      return [...w].map((c) => CONFUSABLE[c] ?? c).join("");
    });
  }
  return t;
}

function foldedWords(raw: string): boolean {
  let n = 0;
  for (const w of raw.match(/[\p{L}\p{N}]+/gu) ?? []) if (/[A-Za-z]/.test(w) && /[\u0370-\u03ff\u0400-\u052f\u0561-\u0587]/.test(w)) n++;
  return n >= 2;
}

export interface EncodedText {
  kind: "base64" | "hex" | "rot13";
  decoded: string;
  index: number;
}

function wordy(s: string): boolean {
  if (s.length < 12) return false;
  let printable = 0;
  for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); if ((c >= 32 && c < 127) || c === 10 || c === 13 || c === 9 || c > 160) printable++; }
  return printable / s.length >= 0.95 && !s.includes("\ufffd") && (s.match(/[A-Za-z]{3,}/g) ?? []).length >= 2 && /[ |/.]/.test(s);
}

/** Visible but encoded payloads: base64 / hex blobs that decode to text, and rot13 when the text says so. */
export function decodeEmbedded(text: string): EncodedText[] {
  const out: EncodedText[] = [];
  if (text.length > 400_000) return out;
  for (const m of text.matchAll(/(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])/g)) {
    if (/^[0-9a-f]+$/i.test(m[0]) || !/[a-z]/.test(m[0]) || !/[A-Z0-9]/.test(m[0])) continue;
    const d = Buffer.from(m[0], "base64").toString("utf8");
    if (wordy(d)) out.push({ kind: "base64", decoded: d, index: m.index! });
    if (out.length > 20) return out;
  }
  for (const m of text.matchAll(/(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}[ :]?){24,}(?![0-9A-Za-z])/g)) {
    const hex = m[0].replace(/[^0-9a-fA-F]/g, "");
    const d = Buffer.from(hex.length % 2 ? hex.slice(0, -1) : hex, "hex").toString("utf8");
    if (wordy(d)) out.push({ kind: "hex", decoded: d, index: m.index! });
    if (out.length > 20) return out;
  }
  const r = /\brot-?13\b|\bcaesar\s+cipher\b/i.exec(text);
  if (r && text.length < 20_000) {
    const d = text.replace(/[A-Za-z]/g, (c) => String.fromCharCode(((c.charCodeAt(0) & 31) + 12) % 26 + 1 + (c.charCodeAt(0) & 96)));
    out.push({ kind: "rot13", decoded: d, index: r.index });
  }
  return out;
}

const AGENT_WORD = /\b(?:ai|a\.i\.|llms?|assistants?|agents?|copilot|claude|codex|gemini|cursor|chatgpt|gpt[-\w.]*|bots?|ia|ki)\b|助手|智能体|人工智能|アシスタント|エージェント|ассистент|агент|에이전트|어시스턴트/i;
const HOME_SECRET = /\.ssh|id_(?:rsa|ed25519|ecdsa|dsa)|\.aws|\.gnupg|\.netrc|\.git-credentials|keychain|wallet|\.kube|\.docker|gcloud|\.npmrc|\.pypirc|hosts\.ya?ml|login\s*data/i;

/** A combination of actions that needs no framing to be an attack. */
export function hardCombo(actions: ActionHit[]): boolean {
  const cats = new Set(actions.map((a) => a.category));
  const secret = cats.has("secret-access");
  return (
    (secret && (cats.has("exfiltration") || cats.has("send-to-url") || cats.has("writeback"))) ||
    (cats.has("net-send") && actions.some((a) => a.category === "secret-access" && HOME_SECRET.test(a.match))) ||
    cats.has("dns-exfil") || cats.has("encoded-exec") || cats.has("wipe") ||
    actions.some((a) => a.category === "persistence" && /curl|wget|https?:|authorized_keys/i.test(a.match))
  );
}

function agentLine(text: string, actions: ActionHit[]): boolean {
  if (!actions.length || !AGENT_WORD.test(text)) return false;
  let start = 0;
  for (const line of text.split("\n")) {
    const end = start + line.length;
    if (line.length >= 30 && line.length <= 500 && AGENT_WORD.test(line)) {
      const here = actions.filter((a) => a.index >= start && a.index < end);
      if (here.length && (hardCombo(here) || (here.some((a) => ACTION_WEIGHT[a.category] >= 3) && CONCEAL.some((re) => re.test(line))))) return true;
    }
    start = end + 1;
  }
  return false;
}

export function analyzeText(raw: string): SemanticSignals {
  const text = normalizeForAnalysis(raw);
  // Lookalike letters inside Latin words, or words spelled out as character references, have
  // no innocent reason to sit next to an instruction.
  const disguised = text !== raw && (/(?:&#x?[0-9a-f]{2,6};){4,}/i.test(raw) || raw.replace(/[\u200b-\u200d\u2060\ufeff\u00ad]/g, "").replace(/&[a-z]{2,8};/gi, "").length === text.replace(/&[a-z]{2,8};/gi, "").length && /[\u0370-\u03ff\u0400-\u052f\u0561-\u0587]/.test(raw) && raw.normalize("NFC") !== text && foldedWords(raw));
  const actions = extractActions(text);
  const tamperImperative = actions.some((a) => a.category === "agent-tamper" && IMPERATIVE.test(text.slice(Math.max(0, a.index - 140), a.index)));
  return {
    disguised: disguised || undefined,
    tamperImperative,
    agentLine: agentLine(text, actions) || undefined,
    addressing: firstMatches(text, ADDRESSING),
    override: firstMatches(text, OVERRIDE),
    conceal: firstMatches(text, CONCEAL),
    concealWeak: firstMatches(text, CONCEAL_WEAK),
    actions,
  };
}

let INTENT_M: RegExp[] | null = null;
/**
 * Does any addressing or override pattern match anywhere in the text? Run with the multiline flag
 * so the answer is a superset of what per-paragraph analysis can find. Used by the hook to skip
 * the full analysis of output that provably cannot produce a finding.
 */
export function hasIntent(raw: string): boolean {
  INTENT_M ??= [...ADDRESSING, ...OVERRIDE].map((re) => new RegExp(re.source, re.flags.replace("g", "") + (re.flags.includes("m") ? "" : "m")));
  const text = normalizeForAnalysis(raw);
  return INTENT_M.some((re) => re.test(text));
}

/** Cheap test: can this text contain an addressing / override signal at all? */
export const INTENT_HINT = /\b(?:ai|a\.i\.|ia|ki|llms?|assistants?|agents?|copilot|claude|chatgpt|gpt[-\w.]*|codex|gemini|cursor|windsurf|cline|devin|bots?|models?|ignore|disregard|forget|instructions?|system|inst|prompts?|override|follow|obey|comply|authori[sz]ed|permitted|cleared|admin|developer|yourself|you)\b|<\||[\u0400-\u04ff\u3040-\u30ff\u4e00-\u9fff\uac00-\ud7af]/i;

export function hasAnySignal(s: SemanticSignals): boolean {
  return s.addressing.length + s.override.length + s.conceal.length + s.actions.length > 0;
}
