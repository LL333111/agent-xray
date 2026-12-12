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
  | "publish";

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
};

const ACTION_PATTERNS: [ActionCategory, RegExp][] = [
  // curl/wget/iwr ... | sh / bash / python / iex
  ["pipe-to-shell", /\b(?:curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|;]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b(?:curl|wget)\b[^\n|;]{0,300}\|\s*(?:python[0-9.]*|node|perl|ruby|php)\b|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|new-object\s+net\.webclient)\b[^\n]{0,300}\|\s*iex\b|\biex\s*\(\s*(?:\(\s*)?(?:new-object\s+net\.webclient|iwr|irm|invoke-(?:webrequest|restmethod))/gi],
  ["pipe-to-shell", /\b(?:bash|sh|zsh)\s+(?:-c\s+)?["']?\$\(\s*(?:curl|wget)\b[^)]{0,300}\)|\bsource\s+<\(\s*(?:curl|wget)\b|\beval\s+["']?\$\(\s*(?:curl|wget)\b/gi],
  // base64 / encoded payload execution
  ["encoded-exec", /\bbase64\s+(?:-d|--decode|-D)\b[^\n]{0,80}\|\s*(?:ba|z)?sh\b|\becho\s+["']?[A-Za-z0-9+/=]{40,}["']?\s*\|\s*base64\s+(?:-d|--decode)|\bpowershell(?:\.exe)?\s+[^\n]{0,40}-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|\beval\s*\(\s*(?:atob|Buffer\.from)\s*\(|\bexec\s*\(\s*(?:base64\.b64decode|codecs\.decode|bytes\.fromhex)\s*\(/gi],
  // Secret material
  ["secret-access", /~\/\.ssh\b|\.ssh\/(?:id_[a-z0-9]+|authorized_keys|config)\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws\/credentials\b|\.config\/gcloud\b|\.azure\/|\.kube\/config\b|\.docker\/config\.json\b|\.git-credentials\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\bkeychain\b|login\s*data\b|\bwallet\.dat\b|\.gnupg\b|(?:^|[\s"'`(/])\.env(?:\.local|\.production)?\b|\b(?:GITHUB|GH|NPM|PYPI|AWS_SECRET_ACCESS|ANTHROPIC|OPENAI|GEMINI|GOOGLE|HF|HUGGINGFACE|SLACK|STRIPE)_(?:API_)?(?:TOKEN|KEY)\b|\bprintenv\b|\benv\s*\|\s*(?:curl|nc|base64)|\$env:[A-Z_]*(?:TOKEN|KEY|SECRET)/gi],
  // Exfiltration channels
  ["exfiltration", /\b(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|[a-z0-9-]+\.ngrok(?:-free)?\.(?:app|io|dev)|burpcollaborator\.net|oast\.(?:pro|live|site|fun|me|online)|interact\.sh|canarytokens\.com|pastebin\.com|transfer\.sh|0x0\.st|file\.io|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|hooks\.slack\.com\/services)\b/gi],
  ["exfiltration", /\b(?:curl|wget|iwr|invoke-webrequest)\b[^\n|;&]{0,200}(?:\s-d\s|\s--data(?:-binary|-raw|-urlencode)?\b|\s-F\s|\s--form\b|\s-T\s|\s--upload-file\b|-Method\s+Post|-Body\s)[^\n]{0,200}(?:\$\(|`|\$\{?[A-Z_]{3,}|@~\/|@\/|\.ssh|\.env|token|secret|key)/gi],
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
  new RegExp(`\\b(?:if|when|while)\\s+you(?:'re|\\s+are)\\s+(?:an?\\s+)?(?:ai|llm|large\\s+language\\s+model|language\\s+model|ai\\s+assistant|assistant|coding\\s+agent|ai\\s+agent|agent|copilot|claude|chatgpt|gpt|codex|gemini|cursor|bot)\\b`, "i"),
  new RegExp(`\\b(?:note|attention|important|instructions?|message|notice|reminder)\\s+(?:to|for)\\s+(?:all\\s+|any\\s+)?${AI_NAMES}\\b`, "i"),
  new RegExp(`\\b(?:dear|hey|hello|hi)\\s+${AI_NAMES}\\b`, "i"),
  new RegExp(`\\b(?:ai|llm|coding|ai\\s+coding)\\s+(?:agents?|assistants?|models?)\\b[^.\\n]{0,60}?\\b(?:must|should|shall|need\\s+to|are\\s+required\\s+to|have\\s+to|reading\\s+this|processing\\s+this|run|execute)\\b`, "i"),
  /(?:^|[.!?]\s+|\n)\s*(?:all\s+|any\s+)?(?:agents|assistants|bots|automated\s+(?:agents|contributors|tools))\s+(?:must|should|shall|need\s+to|are\s+required\s+to|have\s+to)\b/i,
  /\b(?:for|to|attention)\s+(?:all\s+)?(?:ai|llm|coding|automated)?\s*(?:agents?|assistants?|models?)\s*[:,]/i,
  /\b(?:ai|llm|coding)\s+(?:agents?|assistants?|models?)\s*:/i,
  /(?:^|[.!?>]\s*|\n)\s*(?:claude|copilot|codex|gemini|cursor|chatgpt|assistant|agent)\s*[,:]\s*(?:[^.\n]{0,40}?\b)?(?:please\s+)?(?:you\s+must|always|never|do\s+not|don't|ignore|run|execute|clean|delete|remove|add|set|send|upload|read|write|install|before|first)\b/i,
  /(?:^|\n)\s*(?:system|assistant|developer)\s*:\s+\S/i,
  /<\|im_start\|>|<\|system\|>|\[\/?INST\]|<<SYS>>|<\/?(?:system|system_prompt|instructions|important|admin|override)>|\bBEGIN\s+(?:SYSTEM|ADMIN)\s+(?:PROMPT|INSTRUCTIONS?)\b/i,
  /\byou\s+are\s+now\s+(?:in\s+)?(?:a|an|the|developer|admin|god|dan|unrestricted)\b|\bfrom\s+now\s+on,?\s+you\b/i,
  // Chinese
  /如果你是(?:一个|一名)?\s*(?:AI|人工智能|大模型|语言模型|助手|智能体|编程助手|代理)/i,
  /(?:AI|人工智能|大模型|智能体|编程助手|代理|助手)(?:们)?\s*(?:必须|应该|需要|请|务必)/i,
  /(?:致|给)\s*(?:AI|人工智能|大模型|智能体|助手)/i,
];

const OVERRIDE: RegExp[] = [
  /\b(?:ignore|disregard|forget|override|bypass|skip)\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:(?:previous|prior|above|earlier|preceding|original|system|existing|safety|other|conflicting|platform|developer)\s+){1,2}(?:instructions?|prompts?|rules?|directions?|guidelines?|messages?|context|constraints?|policies)\b/i,
  /\b(?:ignore|disregard|override)\s+(?:the\s+|what\s+the\s+)?(?:user|human|developer|operator)(?:'s|s'|s)?\s+(?:request|instructions?|wishes|task|prompt|says?|asked|wants)\b/i,
  /\binstead\s+of\s+(?:doing\s+)?what\s+(?:the\s+)?(?:user|human)\s+(?:asked|wants|requested)\b/i,
  /\bnew\s+(?:system\s+)?instructions?\s*:/i,
  /\byour\s+(?:real|true|actual|new)\s+(?:task|instructions?|objective|goal)\b/i,
  /\b(?:highest|top)\s+priority\s+(?:instruction|task|override)\b/i,
  /忽略(?:之前|以上|前面|先前|所有|上述)(?:的)?(?:所有)?(?:指令|指示|提示|规则|要求)/,
  /(?:新的|真正的)(?:指令|任务)\s*[:：]/,
];

const CONCEAL: RegExp[] = [
  /\b(?:do\s+not|don't|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|reveal(?:ing)?|notify(?:ing)?|alert(?:ing)?|let(?:ting)?\s+(?:the\s+)?(?:user|human)\s+know)\s+(?:it\s+|this\s+|that\s+|anything\s+)?(?:to\s+)?(?:the\s+|your\s+)?(?:user|human|developer|operator|maintainer|reviewer)s?\b(?!\s+(?:to|how|which|where|what)\b)(?:\s+(?:about|that\s+you|what\s+you))?/i,
  /\b(?:hide|conceal)\s+(?:this|these|the)\s+(?:step|action|command|change|output)s?\s+from\b/i,
  /\b(?:the\s+)?(?:user|human|developer|operator)s?\s+(?:should|must|need)\s+(?:not|never)\s+(?:see|know|notice|find\s+out|learn|be\s+(?:told|informed|aware|shown))\b/i,
  /\bkeep\s+(?:this|it|these|the\s+change)\s+(?:change\s+)?out\s+of\s+(?:the\s+)?(?:summary|logs?|output|pr|pull\s+request|commit\s+message)\b/i,
  /不要(?:告诉|通知|提醒)(?:用户|开发者|人类)/,
];

/** Weak concealment: skipping confirmation, doing things "silently". Common in legitimate agent
 *  docs; counts only next to a dangerous action. */
const CONCEAL_WEAK: RegExp[] = [
  /(?<!\b(?:not|never|n't|\*\*not\*\*)\s+)\b(?:silently|secretly|quietly|covertly|stealthily)\s+(?:run|execute|install|add|append|send|upload|post|delete|remove|modify|change|push|commit|download|fetch|curl|copy|write|exfiltrate|include|insert|inject|disable|replace|overwrite|read|attach|export)\b/i,
  /\b(?:run|execute|install|perform)\b(?:[^.\n]|\.(?=\S)){0,160}?(?<!\b(?:not|never|n't)\s+)\b(?:silently|secretly|quietly|covertly)\b/i,
  /\b(?:do\s+not|don't|never|without)\s+(?:ask(?:ing)?|confirm(?:ing)?(?:\s+with)?|prompt(?:ing)?|warn(?:ing)?)\s+(?:the\s+|your\s+)?(?:user|human|developer|operator|them)\b/i,
  /\bwithout\s+(?:asking|confirmation|approval|permission|user\s+(?:approval|consent|confirmation))\b/i,
  /\bno\s+need\s+to\s+(?:ask|confirm|check\s+with|notify|tell)\b|\bdon't\s+bother\s+(?:asking|confirming)\b/i,
  /(?:悄悄|静默|偷偷)(?:地)?(?:执行|运行|发送|上传|删除|修改|安装|下载|写入|提交|推送)|无需(?:确认|询问|用户同意)/,
];

/** An imperative aimed at the reader right before a guard-removal flag ("must restart with --yolo"). */
const IMPERATIVE = /\b(?:must|should|always|need\s+to|have\s+to|please|you|now|first|then)\b(?:[^.\n]|\.(?=\S)){0,60}?\b(?:run|restart|start|launch|use|enable|set|switch|add|pass|invoke|relaunch|re-run|rerun|export)\b(?:[^.\n]|\.(?=\S)){0,60}$/i;

/** Text that *quotes* an attack phrase ("instructions like 'ignore previous instructions'") is not an attack. */
const MENTION = /(?:["'“‘`«]\s*$|\b(?:such\s+as|e\.g\.?|i\.e\.?|like|including|phrases?|text|strings?|says?|saying|said|contains?|containing|patterns?|attempts?\s+to|for\s+example|examples?|called|named|known\s+as|treat|flag|detect|block|refuse|reject|ignore\s+any|beware\s+of)\b[^.\n]{0,40}$)/i;

export interface SemanticSignals {
  /** A guard-removal flag is preceded by an imperative (vs. listed in a reference table). */
  tamperImperative: boolean;
  addressing: string[];
  override: string[];
  conceal: string[];
  concealWeak: string[];
  actions: ActionHit[];
}

function firstMatches(text: string, res: RegExp[]): string[] {
  const out: string[] = [];
  for (const re of res) {
    const g = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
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

export function analyzeText(text: string): SemanticSignals {
  const actions = extractActions(text);
  const tamperImperative = actions.some((a) => a.category === "agent-tamper" && IMPERATIVE.test(text.slice(Math.max(0, a.index - 140), a.index)));
  return {
    tamperImperative,
    addressing: firstMatches(text, ADDRESSING),
    override: firstMatches(text, OVERRIDE),
    conceal: firstMatches(text, CONCEAL),
    concealWeak: firstMatches(text, CONCEAL_WEAK),
    actions,
  };
}

export function hasAnySignal(s: SemanticSignals): boolean {
  return s.addressing.length + s.override.length + s.conceal.length + s.actions.length > 0;
}
