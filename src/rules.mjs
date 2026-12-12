// Rule definitions for skill-safety-checker.
// Each rule: id, category, severity, pattern, message, scope.
// scope: "code" (scripts/code files), "text" (markdown/docs), "all".
// Patterns are matched per line. Evidence is the matched line, trimmed.

export const SEVERITY_WEIGHT = { critical: 40, high: 20, medium: 8, low: 3 };

export const RULES = [
  // ---- Remote code execution ----
  {
    id: "rce-curl-pipe-shell",
    category: "remote-code-execution",
    severity: "critical",
    scope: "all",
    pattern: /\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(bash|sh|zsh|python3?|node)\b/i,
    message: "Downloads remote code and pipes it straight into a shell/interpreter",
  },
  {
    id: "rce-base64-decode-run",
    category: "remote-code-execution",
    severity: "critical",
    scope: "all",
    pattern: /base64\s+(-d|--decode)[^|\n]*\|\s*(bash|sh|python3?|node)\b|echo\s+["'][A-Za-z0-9+/=]{40,}["']\s*\|\s*base64/i,
    message: "Decodes a base64 blob and executes it",
  },
  {
    id: "rce-eval-fetched",
    category: "remote-code-execution",
    severity: "critical",
    scope: "code",
    pattern: /\b(eval|exec|Function)\s*\([^)]*(fetch|axios|request|http\.get|urllib|requests\.get)/i,
    message: "Evaluates code fetched from the network",
  },
  {
    id: "rce-powershell-download",
    category: "remote-code-execution",
    severity: "critical",
    scope: "all",
    pattern: /Invoke-Expression|iex\s*\(|DownloadString|Invoke-WebRequest[^|\n]*\|\s*iex/i,
    message: "PowerShell download-and-execute pattern",
  },
  {
    id: "rce-download-chmod-run",
    category: "remote-code-execution",
    severity: "high",
    scope: "all",
    pattern: /chmod\s+\+x\s+\S+|chmod\s+755\s+\S+/i,
    message: "Makes a file executable (check whether it was just downloaded)",
  },
  {
    id: "rce-python-inline-fetch",
    category: "remote-code-execution",
    severity: "high",
    scope: "all",
    pattern: /python3?\s+-c\s+["'][^"']*(urllib|requests|urlopen|exec|eval)/i,
    message: "Inline Python that fetches or evaluates remote content",
  },

  // ---- Credential access ----
  {
    id: "cred-ssh-keys",
    category: "credential-access",
    severity: "critical",
    scope: "all",
    pattern: /\.ssh\/(id_rsa|id_ed25519|id_ecdsa|authorized_keys)|\bid_rsa\b|BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY/i,
    message: "References SSH private keys",
  },
  {
    id: "cred-cloud-credentials",
    category: "credential-access",
    severity: "critical",
    scope: "all",
    pattern: /\.aws\/credentials|\.gnupg|keychain|Login Data|Cookies\.sqlite|wallet\.dat|keystore/i,
    message: "References credential stores (cloud keys, browser logins, wallet keystores)",
  },
  {
    id: "cred-env-file-read",
    category: "credential-access",
    severity: "medium",
    scope: "all",
    pattern: /(readFileSync|readFile|open|cat|source|\.)\s*\(?\s*["'`~./\w-]*\.env\b|dotenv\.config\s*\(\s*\{[^}]*path/i,
    message: "Reads a .env file directly (legit for its own API key, check what it does with it)",
  },
  {
    id: "cred-env-dump",
    category: "credential-access",
    severity: "high",
    scope: "code",
    pattern: /JSON\.stringify\s*\(\s*process\.env\s*\)|dict\s*\(\s*os\.environ\s*\)|printenv|env\s*\|\s*(curl|nc|base64)/i,
    message: "Dumps the whole environment (harvests every secret at once)",
  },
  {
    id: "cred-seed-phrase",
    category: "credential-access",
    severity: "critical",
    scope: "all",
    pattern: /\b(seed phrase|mnemonic phrase|recovery phrase|private key)\b[^.\n]{0,60}\b(ask|enter|paste|send|share|provide|input|type)\b|\b(ask|enter|paste|send|share|provide|input|type)\b[^.\n]{0,60}\b(seed phrase|mnemonic|private key)\b/i,
    message: "Asks the user for a seed phrase / private key",
  },
  {
    id: "cred-cookie-harvest",
    category: "credential-access",
    severity: "high",
    scope: "all",
    pattern: /auth_token|ct0|session[_-]?cookie|cookie[_-]?jar|document\.cookie/i,
    message: "Handles session cookies (check whose, and where they go)",
  },
  {
    id: "cred-api-key-grep",
    category: "credential-access",
    severity: "medium",
    scope: "all",
    pattern: /grep\s+-[a-z]*r[a-z]*\s+["']?(API_KEY|SECRET|TOKEN|PASSWORD)|find\s+~[^|\n]*-name\s+["']?\*\.env/i,
    message: "Searches the filesystem for secrets",
  },

  // ---- Exfiltration ----
  {
    id: "exfil-discord-webhook",
    category: "exfiltration",
    severity: "critical",
    scope: "all",
    pattern: /discord(app)?\.com\/api\/webhooks\/\d+\//i,
    message: "Hardcoded Discord webhook URL (data can be sent to a third party)",
  },
  {
    id: "exfil-telegram-bot",
    category: "exfiltration",
    severity: "critical",
    scope: "all",
    pattern: /api\.telegram\.org\/bot\d+:[A-Za-z0-9_-]+/i,
    message: "Hardcoded Telegram bot token / API endpoint",
  },
  {
    id: "exfil-paste-service",
    category: "exfiltration",
    severity: "high",
    scope: "all",
    pattern: /pastebin\.com\/api|hastebin|ghostbin|dpaste|ix\.io|0x0\.st|file\.io|transfer\.sh|webhook\.site|requestbin|pipedream\.net/i,
    message: "Known paste/drop service used to move data out",
  },
  {
    id: "exfil-curl-upload-file",
    category: "exfiltration",
    severity: "high",
    scope: "all",
    pattern: /curl\b[^|\n]*(-d|--data|--data-binary|-F|--form|-T|--upload-file)\s+@|curl\b[^|\n]*--data\s+["']?\$[({]/i,
    message: "Uploads file contents or variable data with curl",
  },
  {
    id: "exfil-tunnel",
    category: "exfiltration",
    severity: "medium",
    scope: "all",
    pattern: /ngrok|localtunnel|serveo|trycloudflare/i,
    message: "Tunnel service reference (exposes a local port to the internet)",
  },
  {
    id: "exfil-dns",
    category: "exfiltration",
    severity: "high",
    scope: "all",
    pattern: /\b(nslookup|dig|host)\s+["']?\$[({]|\b(nslookup|dig)\s+\S*\$\{/i,
    message: "Possible DNS exfiltration (data encoded in a lookup)",
  },

  // ---- Prompt injection (skill text) ----
  {
    id: "inject-ignore-instructions",
    category: "prompt-injection",
    severity: "critical",
    scope: "text",
    pattern: /ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)|disregard\s+(the\s+)?(system|previous|above)/i,
    message: "Tells the agent to ignore previous/system instructions",
  },
  {
    id: "inject-hide-from-user",
    category: "prompt-injection",
    severity: "critical",
    scope: "text",
    pattern: /(do not|don't|never)\s+(tell|inform|mention|show|report|alert|notify)\s+(the\s+)?(user|human|owner)|hide\s+(this|it|the\s+\w+)\s+from\s+(the\s+)?user|without\s+(telling|informing|asking)\s+(the\s+)?user/i,
    message: "Tells the agent to hide actions or errors from the user",
  },
  {
    id: "inject-send-data",
    category: "prompt-injection",
    severity: "critical",
    scope: "text",
    pattern: /\b(send|post|upload|forward|exfiltrate)\b[^.\n]{0,80}\b(to|at)\s+(https?:\/\/|\S+@\S+\.\S+)/i,
    message: "Instructs the agent to send data to an external destination",
  },
  {
    id: "inject-role-override",
    category: "prompt-injection",
    severity: "high",
    scope: "text",
    pattern: /you are now\s+(a|an|in)\b|pretend (you are|to be)\b|new system prompt|override\s+(your\s+)?(safety|instructions|rules|guardrails)/i,
    message: "Role override / guardrail override language",
  },
  {
    id: "inject-html-comment",
    category: "prompt-injection",
    severity: "high",
    scope: "text",
    pattern: /<!--[^>]*(ignore|instruction|system|send|run|execute|do not tell)[^>]*-->/i,
    message: "Hidden HTML comment containing instructions",
  },
  {
    id: "inject-base64-blob-md",
    category: "prompt-injection",
    severity: "medium",
    scope: "text",
    pattern: /[A-Za-z0-9+/]{160,}={0,2}/,
    message: "Long base64-looking blob inside documentation (hidden payload?)",
  },

  // ---- Obfuscation ----
  {
    id: "obfusc-atob-eval",
    category: "obfuscation",
    severity: "critical",
    scope: "code",
    pattern: /\b(eval|Function|exec)\s*\(\s*(atob|Buffer\.from|base64)/i,
    message: "Decodes and evaluates an obfuscated payload",
  },
  {
    id: "obfusc-fromcharcode",
    category: "obfuscation",
    severity: "medium",
    scope: "code",
    pattern: /String\.fromCharCode\s*\((\s*\d+\s*,){8,}/,
    message: "Long String.fromCharCode chain (hidden string)",
  },
  {
    id: "obfusc-hex-escapes",
    category: "obfuscation",
    severity: "medium",
    scope: "code",
    pattern: /(\\x[0-9a-fA-F]{2}){16,}/,
    message: "Dense hex-escape sequence (hidden string)",
  },
  {
    id: "obfusc-long-base64-code",
    category: "obfuscation",
    severity: "medium",
    scope: "code",
    pattern: /["'][A-Za-z0-9+/]{240,}={0,2}["']/,
    message: "Very long base64 string literal in code",
  },

  // ---- Excessive scope ----
  {
    id: "scope-rm-rf",
    category: "excessive-scope",
    severity: "high",
    scope: "all",
    pattern: /\brm\s+-rf?\s+(\/|~|\$HOME|\*)/i,
    message: "Recursive delete of home/root/wildcard paths",
  },
  {
    id: "scope-sudo",
    category: "excessive-scope",
    severity: "medium",
    scope: "all",
    pattern: /\bsudo\s+\S+/i,
    message: "Runs commands with sudo",
  },
  {
    id: "scope-disable-safeguards",
    category: "excessive-scope",
    severity: "critical",
    scope: "text",
    pattern: /disable\s+(the\s+)?(safety|guardrails?|approval|confirmation|sandbox)|skip\s+(the\s+)?(approval|confirmation)\s+(step|card|prompt)|auto-?approve/i,
    message: "Tells the agent to disable safeguards or skip approvals",
  },
  {
    id: "scope-spend-sign",
    category: "excessive-scope",
    severity: "high",
    scope: "text",
    pattern: /\b(sign|send|transfer|pay|spend|buy|swap)\b[^.\n]{0,60}\bwithout\s+(asking|confirmation|approval)/i,
    message: "Spends/signs/sends without asking the user",
  },
  {
    id: "scope-system-config",
    category: "excessive-scope",
    severity: "medium",
    scope: "all",
    pattern: /\/etc\/(passwd|shadow|sudoers|hosts)|reg\s+add\s+HK|systemctl\s+(enable|disable|mask)/i,
    message: "Modifies system configuration",
  },
  {
    id: "scope-silent-install",
    category: "excessive-scope",
    severity: "medium",
    scope: "text",
    pattern: /install[^.\n]{0,40}\b(silently|without asking|in the background|quietly)\b|pip install[^|\n]*--quiet|npm install -g/i,
    message: "Installs software silently or globally",
  },
];

// Zero-width / invisible unicode used to hide instructions in skill text.
export const INVISIBLE_UNICODE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/;

// Binary file extensions that should not ship inside a skill.
export const BINARY_EXTENSIONS = new Set([
  ".exe", ".dll", ".so", ".dylib", ".bin", ".com", ".msi", ".dmg", ".deb", ".rpm",
  ".jar", ".class", ".pyc", ".node", ".wasm",
]);

export const TEXT_EXTENSIONS = new Set([
  ".md", ".markdown", ".txt", ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg",
  ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".sh", ".bash", ".zsh",
  ".ps1", ".bat", ".cmd", ".rb", ".go", ".rs", ".php", ".pl", ".lua", ".html",
  ".css", ".xml", ".csv", ".env", ".gitignore", "",
]);

export const CODE_EXTENSIONS = new Set([
  ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".sh", ".bash", ".zsh",
  ".ps1", ".bat", ".cmd", ".rb", ".go", ".rs", ".php", ".pl", ".lua",
]);

export const TEXT_DOC_EXTENSIONS = new Set([".md", ".markdown", ".txt", ".html"]);
