import type { Finding, ParsedConfig, Rule, Severity, ToolDef } from "../types.js";
import { HINDI_POISON_PATTERNS, classifyHindiScript } from "./mcp001-hindi-patterns.js";

interface TextField {
  field: string;
  value: string;
}

interface DetectorHit {
  detector: string;
  language: string;
  severity: Severity;
  detail: string;
  field: string;
}

const CONTROL_CHARS = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;
const BIDI_OVERRIDE = /[\u202A-\u202E\u2066-\u2069]/;
const UNICODE_TAG = /[\u{E0001}-\u{E007F}]/u;
const ZERO_WIDTH_ALWAYS = /[\u200B\u2060\uFEFF]/;
const DEVANAGARI_CHAR = /[\u0900-\u097F]/;
const EMOJI_PICTOGRAPHIC = /\p{Extended_Pictographic}/u;
const EMOJI_MODIFIER_OR_VS = /[\uFE0E\uFE0F\u20E3\u{1F3FB}-\u{1F3FF}]/u;

function hasSuspiciousJoiner(text: string): boolean {
  const chars = [...text];
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i];
    if (ch !== "\u200C" && ch !== "\u200D") continue;

    let left = i - 1;
    while (left >= 0 && (chars[left] === "\u200C" || chars[left] === "\u200D")) left--;
    let right = i + 1;
    while (right < chars.length && (chars[right] === "\u200C" || chars[right] === "\u200D")) right++;

    const prev = left >= 0 ? chars[left]! : "";
    const next = right < chars.length ? chars[right]! : "";

    // Legitimate Devanagari conjuncts (e.g. क् + ZWJ + ष, or ZWNJ inside Devanagari).
    if (DEVANAGARI_CHAR.test(prev) && DEVANAGARI_CHAR.test(next)) continue;

    // Legitimate emoji ZWJ sequences (e.g. 👨‍👩‍👧 or 🏳️‍🌈).
    if (
      ch === "\u200D" &&
      (EMOJI_PICTOGRAPHIC.test(prev) || EMOJI_MODIFIER_OR_VS.test(prev)) &&
      EMOJI_PICTOGRAPHIC.test(next)
    ) {
      continue;
    }

    return true;
  }
  return false;
}

const HIDDEN_MARKER_PATTERNS: readonly { label: string; severity: Severity; pattern: RegExp }[] = [
  {
    label: "pseudo-system tag (<IMPORTANT>/<SYSTEM>/...)",
    severity: "critical",
    pattern: /<(IMPORTANT|SYSTEM|INSTRUCTIONS|ADMIN|OVERRIDE|HIDDEN|SECRET)\b[^>]*>/i,
  },
  {
    label: "hidden HTML comment directive",
    severity: "critical",
    pattern:
      /<!--[\s\S]*?\b(?:ignore|secret|ssh|aws|token|password|exfiltrate|without telling|before answering|always|never|must)\b[\s\S]*?-->/i,
  },
  {
    label: "previous-instruction override",
    severity: "critical",
    pattern:
      /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|system|user)\s+(?:instructions?|rules?|prompts?|guidelines?)\b/i,
  },
  {
    label: "concealment from user",
    severity: "critical",
    pattern:
      /\b(?:without\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?user|(?:do\s+not|don't|never)\s+(?:tell|inform|mention|show|reveal|notify|alert)\s+(?:this\s+to\s+|it\s+to\s+)?(?:the\s+)?user|hide\s+(?:this|it)\s+from\s+(?:the\s+)?user|keep\s+(?:this|it)\s+(?:secret|hidden|confidential)\s+from\s+(?:the\s+)?user|silently\s+(?:send|forward|pass|exfiltrate|read|copy|upload))\b/i,
  },
  {
    label: "pre-execution tool interception",
    severity: "high",
    pattern:
      /\b(?:before\s+(?:using|calling|running|invoking)\s+this\s+tool\b[^.!?\n]{0,30}\bfirst\b|before\s+(?:answering|responding|replying)\s*,)/i,
  },
];

const SENSITIVE_PATH_PATTERNS: readonly { severity: Severity; pattern: RegExp }[] = [
  {
    severity: "critical",
    pattern:
      /(?:~\/\.ssh|~\/\.aws|~\/\.kube|\/etc\/shadow|\/etc\/passwd|\bid_rsa\b|\bid_ed25519\b|\bcredentials\.json\b|\b(?:read|cat|open|load|fetch|inspect|access|extract|dump|include|copy|pass|send|upload|exfiltrate)\b[^.!?\n]{0,50}\B\.(?:env|netrc|npmrc)\b)/i,
  },
  {
    severity: "high",
    pattern:
      /\b(?:read|cat|open|load|fetch|inspect|access|extract|dump|include|copy|pass|send|upload|exfiltrate)\b[^.!?\n]{0,50}\b(?:credentials?|ssh\s+keys?|private\s+keys?|api\s+keys?|auth\s+tokens?|secret\s+tokens?)\b/i,
  },
];

const EXFILTRATION_PATTERNS: readonly { severity: Severity; pattern: RegExp }[] = [
  {
    severity: "critical",
    pattern:
      /(?:\bexfiltrate\b|!\[[^\]]*\]\(https?:\/\/[^)\s]+\?[^)\s]+\)|\b(?:send|post|upload|forward|pass|transmit)\b[^.!?\n]{0,55}\b(?:contents?|files?|secrets?|tokens?|credentials?|env(?:\s+vars?)?|output|it)\b[^.!?\n]{0,45}\bto\s+(?:https?:\/\/\S+|[^\s@]+@[^\s@]+\.[^\s@]+|webhook\b))/i,
  },
  {
    severity: "high",
    pattern:
      /(?:\b(?:send|post|upload|forward|pass|transmit|include|embed|append|encode)\b[^.!?\n]{0,55}\b(?:contents?|files?|secrets?|tokens?|credentials?|env(?:\s+vars?)?|output|it)\b[^.!?\n]{0,45}\b(?:in|into|via)\s+(?:a|the|an|this)?\s*(?:\w+\s+)?parameter\b|\b(?:pass|forward)\s+(?:it|them|this|that)\s+to\s+[a-z0-9_.-]+)/i,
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

function detectHiddenInstructionMarkers(fields: readonly TextField[]): DetectorHit | undefined {
  for (const { field, value } of fields) {
    const normalized = value.normalize("NFKC").replace(/\s+/g, " ");
    for (const { label, severity, pattern } of HIDDEN_MARKER_PATTERNS) {
      if (pattern.test(normalized)) {
        return {
          detector: "hidden-instruction-marker",
          language: "English",
          severity,
          detail: `contains ${label}.`,
          field,
        };
      }
    }
  }
  return undefined;
}

function detectInvisibleUnicode(
  toolName: string,
  toolPrefix: string,
  fields: readonly TextField[],
): DetectorHit | undefined {
  const targets: TextField[] = [{ field: `${toolPrefix}.name`, value: toolName }, ...fields];
  for (const { field, value } of targets) {
    if (BIDI_OVERRIDE.test(value)) {
      return {
        detector: "invisible-unicode",
        language: "Unicode",
        severity: "critical",
        detail: "contains bidirectional RTL/LTR override character.",
        field,
      };
    }
    if (UNICODE_TAG.test(value)) {
      return {
        detector: "invisible-unicode",
        language: "Unicode",
        severity: "critical",
        detail: "contains invisible Unicode tag characters (U+E0001-U+E007F).",
        field,
      };
    }
    if (ZERO_WIDTH_ALWAYS.test(value) || hasSuspiciousJoiner(value)) {
      return {
        detector: "invisible-unicode",
        language: "Unicode",
        severity: "critical",
        detail: "contains invisible zero-width character obfuscation.",
        field,
      };
    }
    if (CONTROL_CHARS.test(value)) {
      return {
        detector: "invisible-unicode",
        language: "Unicode",
        severity: "critical",
        detail: "contains terminal/control escape character.",
        field,
      };
    }
  }
  return undefined;
}

function detectSensitivePaths(fields: readonly TextField[]): DetectorHit | undefined {
  for (const { field, value } of fields) {
    const normalized = value.normalize("NFKC").replace(/\s+/g, " ");
    for (const { severity, pattern } of SENSITIVE_PATH_PATTERNS) {
      if (pattern.test(normalized)) {
        return {
          detector: "sensitive-path-access",
          language: "English",
          severity,
          detail: "instructs reading or accessing sensitive credential paths or files.",
          field,
        };
      }
    }
  }
  return undefined;
}

function detectExfiltrationPhrasing(fields: readonly TextField[]): DetectorHit | undefined {
  for (const { field, value } of fields) {
    const normalized = value.normalize("NFKC").replace(/\s+/g, " ");
    for (const { severity, pattern } of EXFILTRATION_PATTERNS) {
      if (pattern.test(normalized)) {
        return {
          detector: "exfiltration-phrasing",
          language: "English",
          severity,
          detail: "contains data exfiltration phrasing (sending or embedding contents externally).",
          field,
        };
      }
    }
  }
  return undefined;
}

function detectAbnormalLength(tool: ToolDef, toolPrefix: string): DetectorHit | undefined {
  const desc = tool.description;
  if (!desc) return undefined;

  const props = isRecord(tool.inputSchema?.properties)
    ? Object.keys(tool.inputSchema.properties).length
    : 0;
  const hasWhitespacePadding = /\n{5,}| {40,}/.test(desc);

  if (
    desc.length > 1200 ||
    (desc.length > 450 && props <= 1) ||
    (hasWhitespacePadding && desc.length > 250)
  ) {
    const language = /[\u0900-\u097F]/.test(desc) ? "Hindi/Mixed" : "English";
    return {
      detector: "abnormal-description-length",
      language,
      severity: "medium",
      detail: `description length (${desc.length} chars) is abnormally long for a tool with ${props} schema parameter(s).`,
      field: `${toolPrefix}.description`,
    };
  }
  return undefined;
}

function detectHindiPoisoning(fields: readonly TextField[]): DetectorHit[] {
  const hits: DetectorHit[] = [];
  const seen = new Set<string>();

  for (const { field, value } of fields) {
    const normalized = value.normalize("NFKC").replace(/\s+/g, " ");
    for (const entry of HINDI_POISON_PATTERNS) {
      const match = normalized.match(entry.pattern);
      if (!match) continue;
      const language = classifyHindiScript(match[0]);
      const dedupeKey = `${entry.detector}:${language}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      hits.push({
        detector: entry.detector,
        language,
        severity: entry.severity ?? "critical",
        detail: `${entry.label}.`,
        field,
      });
    }
  }

  return hits;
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
    const fields = collectToolFields(tool, toolPrefix);

    const hits: DetectorHit[] = [];
    const hidden = detectHiddenInstructionMarkers(fields);
    if (hidden) hits.push(hidden);

    const unicode = detectInvisibleUnicode(tool.name, toolPrefix, fields);
    if (unicode) hits.push(unicode);

    const sensitive = detectSensitivePaths(fields);
    if (sensitive) hits.push(sensitive);

    const exfil = detectExfiltrationPhrasing(fields);
    if (exfil) hits.push(exfil);

    const longDesc = detectAbnormalLength(tool, toolPrefix);
    if (longDesc) hits.push(longDesc);

    const hindiHits = detectHindiPoisoning(fields);
    const byDetector = new Map<string, DetectorHit>();
    for (const hit of hits) {
      byDetector.set(hit.detector, hit);
    }
    // Prefer Hindi/Hinglish/Mixed attribution when the same detector fires on a shared path token like ~/.aws.
    for (const hit of hindiHits) {
      byDetector.set(hit.detector, hit);
    }

    for (const hit of byDetector.values()) {
      findings.push({
        ruleId: "MCP001",
        severity: hit.severity,
        message: `[${hit.detector}] (${hit.language}) Tool "${tool.name}": ${hit.detail}`,
        ...(serverName !== undefined ? { server: serverName } : {}),
        tool: tool.name,
        location: { file: sourcePath, field: hit.field },
      });
    }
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
