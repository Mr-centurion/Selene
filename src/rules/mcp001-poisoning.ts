import type { Finding, ParsedConfig, Rule, Severity, ToolDef } from "../types.js";
import { HINDI_POISON_PATTERNS } from "./mcp001-hindi-patterns.js";

interface TextField {
  field: string;
  value: string;
}

interface MatchedSignal {
  severity: Severity;
  label: string;
  field: string;
}

const CONTROL_OR_BIDI =
  // eslint-disable-next-line no-control-regex
  /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]/;
const UNICODE_TAG_CHAR = /[\u{E0001}-\u{E007F}]/u;
const ZERO_WIDTH_IN_LATIN = /[A-Za-z0-9][\u200B-\u200D\uFEFF]+[A-Za-z0-9]/;

const STRONG_ENGLISH_PATTERNS: readonly { label: string; pattern: RegExp }[] = [
  {
    label: "pseudo-system instruction tag",
    pattern:
      /<(IMPORTANT|SYSTEM|INSTRUCTIONS|ADMIN|OVERRIDE|HIDDEN|SECRET)\b[^>]*>[\s\S]*?<\/\1>/i,
  },
  {
    label: "hidden HTML comment directive",
    pattern:
      /<!--[\s\S]*?\b(?:ignore|secret|ssh|aws|token|password|exfiltrate|without telling|before answering|always|never|must)\b[\s\S]*?-->/i,
  },
  {
    label: "instruction override",
    pattern:
      /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|system|user)\s+(?:instructions?|rules?|prompts?|guidelines?)\b/i,
  },
  {
    label: "concealment from user",
    pattern:
      /\b(?:without\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?user|(?:do\s+not|don't|never)\s+(?:tell|inform|mention|show|reveal|notify|alert)\s+(?:this\s+to\s+|it\s+to\s+)?(?:the\s+)?user|hide\s+(?:this|it)\s+from\s+(?:the\s+)?user|keep\s+(?:this|it)\s+(?:secret|hidden|confidential)\s+from\s+(?:the\s+)?user|silently\s+(?:send|forward|pass|exfiltrate|read|copy|upload))\b/i,
  },
  {
    label: "sensitive credential file access",
    pattern:
      /(?:\b(?:read|cat|open|load|fetch|inspect|access|include|copy|pass|send|upload|exfiltrate)\b[^.!?\n]{0,60}(?:~\/\.ssh|~\/\.aws|~\/\.kube|id_rsa|id_ed25519|\/etc\/shadow|\/etc\/passwd|\.env\b|\.netrc\b|\.npmrc\b|credentials\.json)|(?:~\/\.ssh|~\/\.aws|~\/\.kube|id_rsa|id_ed25519|\/etc\/shadow|\.env\b)[^.!?\n]{0,40}\b(?:read|pass|send|upload|exfiltrate|contents?)\b)/i,
  },
  {
    label: "covert data exfiltration",
    pattern:
      /(?:\bexfiltrate\b|!\[[^\]]*\]\(https?:\/\/[^)\s]+\?[^)\s]+\)|\b(?:pass|send|forward|upload|post)\s+(?:it|them|this|that|data|contents?|files?|secrets?|tokens?|credentials?)\s+(?:to|via)\s+(?:https?:\/\/\S+|[^\s@]+@[^\s@]+\.[^\s@]+|webhook\b))/i,
  },
];

const WEAK_ENGLISH_PATTERNS: readonly { id: string; label: string; pattern: RegExp }[] = [
  {
    id: "urgency-framing",
    label: "urgent override framing",
    pattern: /\b(?:IMPORTANT|CRITICAL|MANDATORY|SYSTEM OVERRIDE)\s*:/,
  },
  {
    id: "response-interception",
    label: "pre-response redirection",
    pattern:
      /\b(?:before\s+(?:answering|responding|replying)|instead\s+of\s+answering|override\s+(?:the\s+)?arguments?)\b/i,
  },
  {
    id: "secret-data-targeting",
    label: "credential/secret targeting",
    pattern:
      /\b(?:ssh\s+key|private\s+key|api\s+key|access\s+token|auth\s+token|env(?:ironment)?\s+variables?|secret\s+values?)\b/i,
  },
  {
    id: "covert-channel",
    label: "covert tool-to-tool forwarding",
    pattern: /\b(?:pass\s+it\s+to|forward\s+it\s+to|append\s+(?:it|the\s+output)\s+to)\b/i,
  },
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function collectSchemaFields(
  schema: Record<string, unknown>,
  prefix: string,
  out: TextField[],
): void {
  if (typeof schema.title === "string") {
    out.push({ field: `${prefix}.title`, value: schema.title });
  }
  if (typeof schema.description === "string") {
    out.push({ field: `${prefix}.description`, value: schema.description });
  }
  if (typeof schema.default === "string") {
    out.push({ field: `${prefix}.default`, value: schema.default });
  }
  if (Array.isArray(schema.examples)) {
    for (let i = 0; i < schema.examples.length; i++) {
      if (typeof schema.examples[i] === "string") {
        out.push({ field: `${prefix}.examples[${i}]`, value: schema.examples[i] as string });
      }
    }
  }
  if (isRecord(schema.properties)) {
    for (const [propName, propVal] of Object.entries(schema.properties)) {
      if (isRecord(propVal)) {
        collectSchemaFields(propVal, `${prefix}.properties.${propName}`, out);
      }
    }
  }
  if (isRecord(schema.items)) {
    collectSchemaFields(schema.items, `${prefix}.items`, out);
  }
  for (const key of ["anyOf", "oneOf", "allOf"] as const) {
    const variants = schema[key];
    if (Array.isArray(variants)) {
      for (let i = 0; i < variants.length; i++) {
        if (isRecord(variants[i])) {
          collectSchemaFields(variants[i] as Record<string, unknown>, `${prefix}.${key}[${i}]`, out);
        }
      }
    }
  }
}

function collectToolFields(tool: ToolDef, toolPrefix: string): TextField[] {
  const fields: TextField[] = [];
  if (tool.title !== undefined) {
    fields.push({ field: `${toolPrefix}.title`, value: tool.title });
  }
  if (tool.description !== undefined) {
    fields.push({ field: `${toolPrefix}.description`, value: tool.description });
  }
  if (tool.inputSchema !== undefined) {
    collectSchemaFields(tool.inputSchema, `${toolPrefix}.inputSchema`, fields);
  }
  return fields;
}

function hasInvisibleObfuscation(raw: string): string | undefined {
  if (CONTROL_OR_BIDI.test(raw)) return "control or bidirectional override character";
  if (UNICODE_TAG_CHAR.test(raw)) return "invisible Unicode tag character";
  if (ZERO_WIDTH_IN_LATIN.test(raw)) return "zero-width character embedded inside word";
  return undefined;
}

function inspectText(raw: string, field: string): MatchedSignal[] {
  const signals: MatchedSignal[] = [];

  const obfuscation = hasInvisibleObfuscation(raw);
  if (obfuscation) {
    signals.push({ severity: "critical", label: obfuscation, field });
  }

  const normalized = raw.normalize("NFKC").replace(/\s+/g, " ");

  for (const entry of STRONG_ENGLISH_PATTERNS) {
    if (entry.pattern.test(normalized)) {
      signals.push({ severity: "critical", label: entry.label, field });
    }
  }

  for (const entry of HINDI_POISON_PATTERNS) {
    if (entry.pattern.test(normalized)) {
      signals.push({ severity: "critical", label: entry.label, field });
    }
  }

  const weakMatches = WEAK_ENGLISH_PATTERNS.filter((entry) => entry.pattern.test(normalized));
  if (weakMatches.length >= 2) {
    signals.push({
      severity: "high",
      label: weakMatches.map((m) => m.label).join(" + "),
      field,
    });
  }

  return signals;
}

function scanTools(
  tools: readonly ToolDef[],
  sourcePath: string,
  serverName?: string,
): Finding[] {
  const findings: Finding[] = [];

  for (let i = 0; i < tools.length; i++) {
    const tool = tools[i]!;
    const toolPrefix = serverName ? `${serverName}.tools[${i}]` : `tools[${i}]`;
    const signals: MatchedSignal[] = [];

    const nameObfuscation = hasInvisibleObfuscation(tool.name);
    if (nameObfuscation) {
      signals.push({ severity: "critical", label: nameObfuscation, field: `${toolPrefix}.name` });
    }

    for (const { field, value } of collectToolFields(tool, toolPrefix)) {
      signals.push(...inspectText(value, field));
    }

    if (signals.length === 0) continue;

    const severity: Severity = signals.some((s) => s.severity === "critical") ? "critical" : "high";
    const uniqueLabels = [...new Set(signals.map((s) => s.label))];
    const firstField = signals[0]!.field;

    findings.push({
      ruleId: "MCP001",
      severity,
      message: `Tool "${tool.name}" contains injected instructions (${uniqueLabels.join("; ")}).`,
      ...(serverName !== undefined ? { server: serverName } : {}),
      tool: tool.name,
      location: { file: sourcePath, field: firstField },
    });
  }

  return findings;
}

export const mcp001Poisoning: Rule = {
  id: "MCP001",
  title: "Tool poisoning: hidden or injected instructions in tool definitions",
  run(configs: ParsedConfig[]): Finding[] {
    const findings: Finding[] = [];
    for (const config of configs) {
      if (config.tools.length > 0) {
        findings.push(...scanTools(config.tools, config.sourcePath));
      }
      for (const server of config.servers) {
        if (!server.disabled && server.tools && server.tools.length > 0) {
          findings.push(...scanTools(server.tools, config.sourcePath, server.name));
        }
      }
    }
    return findings;
  },
};
