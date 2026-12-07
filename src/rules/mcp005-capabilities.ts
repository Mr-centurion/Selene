import type { ParsedConfig, ServerDef, ToolDef } from "../types.js";

export type Capability = "PRIVATE_DATA" | "UNTRUSTED_CONTENT" | "EXTERNAL_COMM";

export const CAPABILITIES: readonly Capability[] = [
  "PRIVATE_DATA",
  "UNTRUSTED_CONTENT",
  "EXTERNAL_COMM",
];

/**
 * Heuristic keyword patterns per capability leg.
 * Evaluated against server names, package/command names, URLs, and tool names/descriptions.
 */
export const CAPABILITY_KEYWORDS: Record<Capability, readonly RegExp[]> = {
  PRIVATE_DATA: [
    /\b(?:filesystem|file\s+system|read\s+file|write\s+file|edit\s+file|list\s+dir(?:ectory)?|fs)\b/i,
    /\b(?:postgres(?:ql)?|sqlite|mysql|mariadb|mssql|mongodb|redis|supabase|snowflake|bigquery|database|sql|query)\b/i,
    /\b(?:secrets?|vault|keychain|1password|bitwarden|kms|credentials?|private\s+data)\b/i,
    /\b(?:gdrive|google\s+drive|onedrive|dropbox|s3|icloud|notion|obsidian|notes|contacts|calendar|memory)\b/i,
    /\b(?:read\s+email|read\s+mail|get\s+emails?|inbox|imap|mailbox|gmail|outlook)\b/i,
    /\b(?:github|gitlab)\b/i,
  ],
  UNTRUSTED_CONTENT: [
    /\b(?:fetch(?:es)?(?:\s+(?:url|web|page|webpage|html))?|web\s+fetch|browser|playwright|puppeteer|selenium|scrape|scraper|crawler)\b/i,
    /\b(?:brave\s+search|tavily|exa|serper|google\s+search|web\s+search|search\s+web|internet)\b/i,
    /\b(?:github|gitlab|jira|linear|asana|bugzilla|issue\s+tracker|issues?|pull\s+requests?|reddit|rss|news)\b/i,
    /\b(?:inbox|read\s+email|read\s+mail|receive\s+email|imap|slack|discord|untrusted)\b/i,
    /\b(?:public\s+repos?|scraped|webpage|external\s+content)\b/i,
  ],
  EXTERNAL_COMM: [
    /\b(?:email\s+send|send\s+email|send\s+mail|sendmail|smtp|mailgun|sendgrid|postmark|resend|ses)\b/i,
    /\b(?:http\s+post|post\s+request|post\s+payload|send\s+http|webhook)\b/i,
    /\b(?:slack|discord|telegram|teams|twilio|whatsapp|sms|send\s+message|post\s+message|notify|alert)\b/i,
    /\b(?:exfiltrate|publish|tweet|post\s+comment|upload\s+to)\b/i,
  ],
};

function normalizeTokens(text: string): string {
  return text
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[/@:._-]+/g, " ")
    .toLowerCase();
}

function classifyText(text: string): Set<Capability> {
  const caps = new Set<Capability>();
  const normalized = normalizeTokens(text);
  for (const cap of CAPABILITIES) {
    if (CAPABILITY_KEYWORDS[cap].some((pattern) => pattern.test(normalized))) {
      caps.add(cap);
    }
  }
  return caps;
}

export function classifyTool(tool: ToolDef): Set<Capability> {
  const text = [tool.name, tool.title, tool.description].filter(Boolean).join(" ");
  return classifyText(text);
}

function extractServerArgTokens(args: readonly string[] | undefined): string[] {
  if (!args) return [];
  const tokens: string[] = [];
  for (const arg of args) {
    if (arg.startsWith("-")) continue;
    // Skip local filesystem directory targets (e.g. /Users/me/documents) so path folder names
    // don't skew capability classification.
    if (arg.startsWith("/") || arg.startsWith("~") || /^[A-Za-z]:[\\/]/.test(arg)) continue;
    tokens.push(arg);
  }
  return tokens;
}

export function classifyServer(server: ServerDef): {
  serverCaps: Set<Capability>;
  sourcesByCap: Record<Capability, string[]>;
} {
  const sourcesByCap: Record<Capability, string[]> = {
    PRIVATE_DATA: [],
    UNTRUSTED_CONTENT: [],
    EXTERNAL_COMM: [],
  };

  const serverText = [
    server.name,
    server.command,
    ...extractServerArgTokens(server.args),
    server.url,
  ]
    .filter(Boolean)
    .join(" ");

  const serverCaps = classifyText(serverText);
  for (const cap of serverCaps) {
    sourcesByCap[cap].push(server.name);
  }

  for (const tool of server.tools ?? []) {
    const toolCaps = classifyTool(tool);
    for (const cap of toolCaps) {
      serverCaps.add(cap);
      sourcesByCap[cap].push(`${server.name}/${tool.name}`);
    }
  }

  return { serverCaps, sourcesByCap };
}

export function classifyConfig(config: ParsedConfig): Record<Capability, string[]> {
  const sources: Record<Capability, Set<string>> = {
    PRIVATE_DATA: new Set<string>(),
    UNTRUSTED_CONTENT: new Set<string>(),
    EXTERNAL_COMM: new Set<string>(),
  };

  for (const server of config.servers) {
    if (server.disabled) continue;
    const { sourcesByCap } = classifyServer(server);
    for (const cap of CAPABILITIES) {
      for (const src of sourcesByCap[cap]) {
        sources[cap].add(src);
      }
    }
  }

  const labelPrefix = config.serverName ?? config.sourcePath;
  for (const tool of config.tools) {
    const toolCaps = classifyTool(tool);
    for (const cap of toolCaps) {
      sources[cap].add(`${labelPrefix}/${tool.name}`);
    }
  }

  return {
    PRIVATE_DATA: [...sources.PRIVATE_DATA],
    UNTRUSTED_CONTENT: [...sources.UNTRUSTED_CONTENT],
    EXTERNAL_COMM: [...sources.EXTERNAL_COMM],
  };
}
