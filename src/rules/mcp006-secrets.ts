import type { Finding, ParsedConfig, Rule, ServerDef, Severity } from "../types.js";

const KNOWN_TOKEN_PATTERNS: readonly { label: string; severity: Severity; pattern: RegExp }[] = [
  {
    label: "PEM private key block",
    severity: "critical",
    pattern: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----/,
  },
  {
    label: "GitHub token",
    severity: "high",
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})\b/,
  },
  {
    label: "Anthropic API key",
    severity: "high",
    pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/,
  },
  {
    label: "OpenAI API key",
    severity: "high",
    pattern: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/,
  },
  {
    label: "AWS access key ID",
    severity: "high",
    pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/,
  },
  {
    label: "Slack token",
    severity: "high",
    pattern: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/,
  },
  {
    label: "Slack webhook URL",
    severity: "high",
    pattern: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]+/,
  },
  {
    label: "GitLab personal access token",
    severity: "high",
    pattern: /\bglpat-[A-Za-z0-9_-]{20,}\b/,
  },
  {
    label: "Stripe live key",
    severity: "high",
    pattern: /\b[rs]k_live_[A-Za-z0-9]{20,}\b/,
  },
  {
    label: "Google API key",
    severity: "high",
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/,
  },
  {
    label: "npm access token",
    severity: "critical",
    pattern: /\bnpm_[A-Za-z0-9]{36}\b/,
  },
  {
    label: "Hugging Face token",
    severity: "high",
    pattern: /\bhf_[A-Za-z0-9]{30,}\b/,
  },
];

const REFERENCE_ONLY =
  /^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]+\}\})$/;

const PLACEHOLDER_VALUE =
  /^(?:<[^>]+>|\[[^\]]+\]|your[-_ ].*|.*[-_ ]here|x{3,}|\*+|\.+|changeme|replace[-_ ]?me|todo|example|placeholder|none|null|undefined|empty|true|false|\d+)$/i;

const SECRET_KEY_WORDS =
  /\b(?:token|secret|password|passwd|pwd|api key|access key|private key|client secret|credentials?|authorization|bearer)\b|\bkey$/;

const NON_SECRET_KEY_WORDS =
  /\b(?:public|path|file|dir|directory|url|uri|endpoint|name|id|type|header|mode|format|timeout|enabled|count)\b/;

const AUTH_SCHEME_PREFIX = /^(?:Bearer|Basic|Token)\s+/i;

const URL_IN_ARG = /\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/gi;
const BEARER_IN_ARG = /\bBearer\s+([^\s"']+)/i;

function normalizeKeyWords(key: string): string {
  return key
    .replace(/^-+/, "")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[._-]+/g, " ")
    .toLowerCase()
    .trim();
}

function isSecretKey(key: string): boolean {
  const words = normalizeKeyWords(key);
  if (!words || NON_SECRET_KEY_WORDS.test(words)) return false;
  return SECRET_KEY_WORDS.test(words);
}

function stripAuthScheme(value: string): string {
  return value.trim().replace(AUTH_SCHEME_PREFIX, "").trim();
}

function isReferenceOrPlaceholder(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  const withoutScheme = stripAuthScheme(trimmed);
  if (!withoutScheme) return true;
  return REFERENCE_ONLY.test(withoutScheme) || PLACEHOLDER_VALUE.test(withoutScheme);
}

export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function characterClassCount(input: string): number {
  let classes = 0;
  if (/[a-z]/.test(input)) classes++;
  if (/[A-Z]/.test(input)) classes++;
  if (/[0-9]/.test(input)) classes++;
  if (/[^A-Za-z0-9]/.test(input)) classes++;
  return classes;
}

function isHighEntropySecret(value: string): boolean {
  const candidate = stripAuthScheme(value);
  if (isReferenceOrPlaceholder(candidate)) return false;
  if (candidate.length < 12) return false;
  if (/\s/.test(candidate)) return false;
  if (characterClassCount(candidate) < 2) return false;
  return shannonEntropy(candidate) >= 3.2;
}

function detectKnownToken(value: string): { label: string; severity: Severity } | undefined {
  if (isReferenceOrPlaceholder(value)) return undefined;
  for (const entry of KNOWN_TOKEN_PATTERNS) {
    if (entry.pattern.test(value)) {
      return { label: entry.label, severity: entry.severity };
    }
  }
  return undefined;
}

function makeFinding(
  severity: Severity,
  message: string,
  server: string,
  file: string,
  field: string,
): Finding {
  return {
    ruleId: "MCP006",
    severity,
    message,
    server,
    location: { file, field },
  };
}

function checkKeyValue(
  key: string,
  value: string,
  field: string,
  serverName: string,
  sourcePath: string,
): Finding | undefined {
  if (isReferenceOrPlaceholder(value)) return undefined;

  const known = detectKnownToken(value);
  if (known) {
    return makeFinding(
      known.severity,
      `Plaintext ${known.label} detected at ${field} [REDACTED].`,
      serverName,
      sourcePath,
      field,
    );
  }

  if (isSecretKey(key) && isHighEntropySecret(value)) {
    return makeFinding(
      "high",
      `High-entropy secret value detected under ${field} [REDACTED].`,
      serverName,
      sourcePath,
      field,
    );
  }

  return undefined;
}

function checkUrlUserinfo(
  rawUrl: string,
  field: string,
  serverName: string,
  sourcePath: string,
): Finding[] {
  const findings: Finding[] = [];
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return findings;
  }

  if (parsed.password && !isReferenceOrPlaceholder(decodeURIComponent(parsed.password))) {
    findings.push(
      makeFinding(
        "high",
        `Plaintext password in URL userinfo at ${field} [REDACTED].`,
        serverName,
        sourcePath,
        field,
      ),
    );
  }

  if (parsed.username) {
    const decodedUser = decodeURIComponent(parsed.username);
    const known = detectKnownToken(decodedUser);
    if (known) {
      findings.push(
        makeFinding(
          known.severity,
          `Plaintext ${known.label} in URL userinfo at ${field} [REDACTED].`,
          serverName,
          sourcePath,
          field,
        ),
      );
    }
  }

  return findings;
}

function scanServer(server: ServerDef, sourcePath: string): Finding[] {
  if (server.disabled) return [];
  const findings: Finding[] = [];

  if (server.env) {
    for (const [key, value] of Object.entries(server.env)) {
      const f = checkKeyValue(key, value, `env.${key}`, server.name, sourcePath);
      if (f) findings.push(f);
    }
  }

  if (server.headers) {
    for (const [key, value] of Object.entries(server.headers)) {
      const f = checkKeyValue(key, value, `headers.${key}`, server.name, sourcePath);
      if (f) findings.push(f);
    }
  }

  if (server.url) {
    const known = detectKnownToken(server.url);
    if (known) {
      findings.push(
        makeFinding(
          known.severity,
          `Plaintext ${known.label} in server URL at url [REDACTED].`,
          server.name,
          sourcePath,
          "url",
        ),
      );
    }
    findings.push(...checkUrlUserinfo(server.url, "url", server.name, sourcePath));
  }

  if (server.args) {
    for (let i = 0; i < server.args.length; i++) {
      const arg = server.args[i]!;
      const field = `args[${i}]`;

      const eqIndex = arg.indexOf("=");
      if (arg.startsWith("-") && eqIndex > 1) {
        const flagName = arg.slice(0, eqIndex);
        const flagValue = arg.slice(eqIndex + 1);
        const f = checkKeyValue(flagName, flagValue, field, server.name, sourcePath);
        if (f) findings.push(f);
      } else if (arg.startsWith("-") && i + 1 < server.args.length && !server.args[i + 1]!.startsWith("-")) {
        const nextVal = server.args[i + 1]!;
        const nextField = `args[${i + 1}]`;
        const f = checkKeyValue(arg, nextVal, nextField, server.name, sourcePath);
        if (f) {
          findings.push(f);
          i++;
          continue;
        }
      }

      const known = detectKnownToken(arg);
      if (known) {
        findings.push(
          makeFinding(
            known.severity,
            `Plaintext ${known.label} in command argument at ${field} [REDACTED].`,
            server.name,
            sourcePath,
            field,
          ),
        );
        continue;
      }

      const bearerMatch = arg.match(BEARER_IN_ARG);
      if (bearerMatch?.[1] && isHighEntropySecret(bearerMatch[1])) {
        findings.push(
          makeFinding(
            "high",
            `Plaintext bearer token in command argument at ${field} [REDACTED].`,
            server.name,
            sourcePath,
            field,
          ),
        );
        continue;
      }

      for (const matchedUrl of arg.match(URL_IN_ARG) ?? []) {
        findings.push(...checkUrlUserinfo(matchedUrl, field, server.name, sourcePath));
      }
    }
  }

  return findings;
}

/** Redacts any known token, URL password, or bearer token from a URL string. */
export function redactUrlSecrets(rawUrl: string): string {
  let result = rawUrl;
  try {
    const parsed = new URL(rawUrl);
    let changed = false;
    if (parsed.password && !isReferenceOrPlaceholder(decodeURIComponent(parsed.password))) {
      parsed.password = "REDACTED";
      changed = true;
    }
    if (parsed.username && detectKnownToken(decodeURIComponent(parsed.username))) {
      parsed.username = "REDACTED";
      changed = true;
    }
    if (changed) result = parsed.toString();
  } catch {
    // non-URL string
  }
  return redactInlineTokens(result);
}

function redactInlineTokens(text: string): string {
  let out = text;
  for (const entry of KNOWN_TOKEN_PATTERNS) {
    const globalPattern = new RegExp(entry.pattern.source, `${entry.pattern.flags.replace(/g/g, "")}g`);
    out = out.replace(globalPattern, "[REDACTED]");
  }
  out = out.replace(BEARER_IN_ARG, (full, tok: string) =>
    isHighEntropySecret(tok) ? full.replace(tok, "[REDACTED]") : full,
  );
  return out;
}

/** Redacts plaintext secrets inside server launch arguments for safe display. */
export function redactArgsSecrets(args: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    const eqIndex = arg.indexOf("=");
    if (arg.startsWith("-") && eqIndex > 1) {
      const flagName = arg.slice(0, eqIndex);
      const flagValue = arg.slice(eqIndex + 1);
      if (checkKeyValue(flagName, flagValue, `args[${i}]`, "", "")) {
        out.push(`${flagName}=[REDACTED]`);
        continue;
      }
    } else if (
      arg.startsWith("-") &&
      i + 1 < args.length &&
      !args[i + 1]!.startsWith("-") &&
      checkKeyValue(arg, args[i + 1]!, `args[${i + 1}]`, "", "")
    ) {
      out.push(arg, "[REDACTED]");
      i++;
      continue;
    }

    let redacted = redactInlineTokens(arg);
    redacted = redacted.replace(URL_IN_ARG, (matchedUrl) => redactUrlSecrets(matchedUrl));
    out.push(redacted);
  }
  return out;
}

export const mcp006Secrets: Rule = {
  id: "MCP006",
  title: "Plaintext secrets in MCP configuration",
  run(configs: ParsedConfig[]): Finding[] {
    return configs.flatMap((config) =>
      config.servers.flatMap((server) => scanServer(server, config.sourcePath)),
    );
  },
};
