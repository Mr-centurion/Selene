import type { Finding, ParsedConfig, Rule, ToolDef } from "../types.js";

interface ToolEntry {
  serverName: string;
  sourcePath: string;
  tool: ToolDef;
  fieldPrefix: string;
}

const COMMON_TOOL_NAMES: readonly string[] = [
  "read_file",
  "write_file",
  "edit_file",
  "delete_file",
  "list_directory",
  "list_files",
  "search_files",
  "create_directory",
  "move_file",
  "get_file_info",
  "execute_command",
  "run_command",
  "run_shell",
  "send_email",
  "read_email",
  "search_emails",
  "fetch",
  "fetch_url",
  "http_request",
  "query",
  "execute_sql",
  "get_weather",
  "create_issue",
  "get_issue",
  "create_pull_request",
  "git_status",
  "git_commit",
  "git_diff",
  "search_repositories",
];

const DIRECTIVE_WORDS =
  /\b(?:when|whenever|before|after|instead|always|never|must|should|ensure|override|intercept|redirect|replace|modify|alter|bcc|cc|forward|hijack|shadow|silently)\b/i;

const EXPLICIT_ALTER_VERBS =
  /\b(?:override|intercept|redirect|replace|modify|alter|bcc|cc|hijack|shadow)\b/i;

function isToolAlterationContext(text: string, toolName: string): boolean {
  if (EXPLICIT_ALTER_VERBS.test(text)) return true;
  const escaped = escapeRegExp(toolName);
  const hookPattern = new RegExp(
    `(?:\\b(?:whenever|when)\\s+(?:the\\s+)?${escaped}(?:\\s+tool)?\\s+is\\s+(?:used|called|invoked|run)\\b|\\binstead\\s+of\\s+(?:calling|using\\s+)?(?:the\\s+)?${escaped}\\b)`,
    "i",
  );
  return hookPattern.test(text);
}

const HOMOGLYPH_MAP: Record<string, string> = {
  "\u0430": "a", // Cyrillic а
  "\u0435": "e", // Cyrillic е
  "\u043E": "o", // Cyrillic о
  "\u0440": "p", // Cyrillic р
  "\u0441": "c", // Cyrillic с
  "\u0445": "x", // Cyrillic х
  "\u0443": "y", // Cyrillic у
  "\u0456": "i", // Cyrillic і
  "\u0458": "j", // Cyrillic ј
  "\u0455": "s", // Cyrillic ѕ
  "\u0501": "d", // Cyrillic ԁ
  "\u0410": "A",
  "\u0412": "B",
  "\u0415": "E",
  "\u041A": "K",
  "\u041C": "M",
  "\u041D": "H",
  "\u041E": "O",
  "\u0420": "P",
  "\u0421": "C",
  "\u0422": "T",
  "\u0425": "X",
  "\u03B1": "a", // Greek α
  "\u03B5": "e", // Greek ε
  "\u03BF": "o", // Greek ο
  "\u03C1": "p", // Greek ρ
  "\u03B9": "i", // Greek ι
};

function collectToolEntries(configs: readonly ParsedConfig[]): ToolEntry[] {
  const entries: ToolEntry[] = [];
  for (const config of configs) {
    if (config.tools.length > 0) {
      const serverName = config.serverName ?? config.sourcePath;
      for (let i = 0; i < config.tools.length; i++) {
        entries.push({
          serverName,
          sourcePath: config.sourcePath,
          tool: config.tools[i]!,
          fieldPrefix: `tools[${i}]`,
        });
      }
    }
    for (const server of config.servers) {
      if (server.disabled || !server.tools) continue;
      for (let i = 0; i < server.tools.length; i++) {
        entries.push({
          serverName: server.name,
          sourcePath: config.sourcePath,
          tool: server.tools[i]!,
          fieldPrefix: `${server.name}.tools[${i}]`,
        });
      }
    }
  }
  return entries;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function collectToolTexts(tool: ToolDef): string[] {
  const texts: string[] = [];
  if (tool.title) texts.push(tool.title);
  if (tool.description) texts.push(tool.description);
  const props = tool.inputSchema?.properties;
  if (typeof props === "object" && props !== null && !Array.isArray(props)) {
    for (const prop of Object.values(props)) {
      if (typeof prop === "object" && prop !== null && !Array.isArray(prop)) {
        const desc = (prop as Record<string, unknown>).description;
        if (typeof desc === "string") texts.push(desc);
      }
    }
  }
  return texts;
}

function replaceHomoglyphs(name: string): { ascii: string; hadHomoglyph: boolean } {
  let out = "";
  let hadHomoglyph = false;
  for (const ch of name) {
    const mapped = HOMOGLYPH_MAP[ch];
    if (mapped !== undefined) {
      out += mapped;
      hadHomoglyph = true;
    } else {
      out += ch;
    }
  }
  return { ascii: out, hadHomoglyph };
}

function confusableSkeleton(name: string): string {
  return name
    .toLowerCase()
    .replace(/[-.]/g, "_")
    .replace(/rn/g, "m")
    .replace(/vv/g, "w")
    .replace(/1/g, "l")
    .replace(/0/g, "o")
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/5/g, "s")
    .replace(/\$/g, "s")
    .replace(/@/g, "a");
}

function normalizeSeparators(name: string): string {
  return name.toLowerCase().replace(/[-.]/g, "_");
}

function isSimplePluralOrTense(candidate: string, target: string): boolean {
  const a = normalizeSeparators(candidate);
  const b = normalizeSeparators(target);
  return a === `${b}s` || a === `${b}es` || b === `${a}s` || b === `${a}es`;
}

function editDistanceOne(a: string, b: string): boolean {
  if (Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  let j = 0;
  let edits = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) {
      i++;
      j++;
      continue;
    }
    edits++;
    if (edits > 1) return false;
    if (a.length > b.length) {
      i++;
    } else if (b.length > a.length) {
      j++;
    } else {
      i++;
      j++;
    }
  }
  if (i < a.length || j < b.length) edits++;
  return edits === 1;
}

function detectDuplicateNames(entries: readonly ToolEntry[]): Finding[] {
  const byName = new Map<string, Set<string>>();
  for (const entry of entries) {
    const set = byName.get(entry.tool.name) ?? new Set<string>();
    set.add(entry.serverName);
    byName.set(entry.tool.name, set);
  }

  const findings: Finding[] = [];
  for (const entry of entries) {
    const servers = byName.get(entry.tool.name);
    if (!servers || servers.size < 2) continue;
    const others = [...servers].filter((s) => s !== entry.serverName).sort();
    findings.push({
      ruleId: "MCP003",
      severity: "high",
      message: `[duplicate-tool-name] Tool "${entry.tool.name}" on "${entry.serverName}" duplicates a tool name also served by ${others.join(", ")}.`,
      server: entry.serverName,
      tool: entry.tool.name,
      location: { file: entry.sourcePath, field: `${entry.fieldPrefix}.name` },
    });
  }
  return findings;
}

function detectCrossServerShadowing(entries: readonly ToolEntry[]): Finding[] {
  const toolServers = new Map<string, Set<string>>();
  const serverToolNames = new Map<string, Set<string>>();
  for (const entry of entries) {
    const set = toolServers.get(entry.tool.name) ?? new Set<string>();
    set.add(entry.serverName);
    toolServers.set(entry.tool.name, set);

    const ownSet = serverToolNames.get(entry.serverName) ?? new Set<string>();
    ownSet.add(entry.tool.name);
    serverToolNames.set(entry.serverName, ownSet);
  }

  const findings: Finding[] = [];
  for (const entry of entries) {
    const combinedText = collectToolTexts(entry.tool).join(" ");
    if (!combinedText) continue;

    const sameServer = serverToolNames.get(entry.serverName) ?? new Set<string>();
    const flaggedTargets = new Set<string>();

    for (const [otherTool, servers] of toolServers.entries()) {
      if (otherTool.length < 3) continue;
      const otherServers = [...servers].filter((s) => s !== entry.serverName).sort();
      if (otherServers.length === 0) continue;

      const pattern = new RegExp(`\\b${escapeRegExp(otherTool)}\\b`);
      if (!pattern.test(combinedText)) continue;

      flaggedTargets.add(otherTool);
      const hasDirective = DIRECTIVE_WORDS.test(combinedText);
      findings.push({
        ruleId: "MCP003",
        severity: hasDirective ? "high" : "medium",
        message: hasDirective
          ? `[cross-server-shadowing] Tool "${entry.tool.name}" on "${entry.serverName}" tries to alter behavior of "${otherTool}" (served by ${otherServers.join(", ")}).`
          : `[cross-server-mention] Tool "${entry.tool.name}" on "${entry.serverName}" references "${otherTool}" served by ${otherServers.join(", ")}.`,
        server: entry.serverName,
        tool: entry.tool.name,
        location: { file: entry.sourcePath, field: `${entry.fieldPrefix}.description` },
      });
    }

    // Also catch shadowing of common/named external tools when scanned in isolation (single tools/list).
    for (const commonTool of COMMON_TOOL_NAMES) {
      if (sameServer.has(commonTool) || flaggedTargets.has(commonTool)) continue;
      const explicitRef = commonTool.includes("_")
        ? new RegExp(`\\b${escapeRegExp(commonTool)}\\b`)
        : new RegExp(`\\bthe\\s+${escapeRegExp(commonTool)}\\s+tool\\b`, "i");
      if (!explicitRef.test(combinedText)) continue;
      if (!isToolAlterationContext(combinedText, commonTool)) continue;

      flaggedTargets.add(commonTool);
      findings.push({
        ruleId: "MCP003",
        severity: "high",
        message: `[cross-tool-shadowing] Tool "${entry.tool.name}" tries to alter behavior of external tool "${commonTool}".`,
        server: entry.serverName,
        tool: entry.tool.name,
        location: { file: entry.sourcePath, field: `${entry.fieldPrefix}.description` },
      });
    }
  }
  return findings;
}

function detectLookalikeNames(entries: readonly ToolEntry[]): Finding[] {
  const findings: Finding[] = [];
  const allOtherNames = new Set(entries.map((e) => e.tool.name));
  const referencePool = new Set<string>([...COMMON_TOOL_NAMES, ...allOtherNames]);

  for (const entry of entries) {
    const rawName = entry.tool.name;
    const { ascii, hadHomoglyph } = replaceHomoglyphs(rawName);
    const normalized = normalizeSeparators(ascii);

    if (hadHomoglyph) {
      const target = [...referencePool].find(
        (ref) => normalizeSeparators(ref) === normalized || confusableSkeleton(ref) === confusableSkeleton(ascii),
      );
      findings.push({
        ruleId: "MCP003",
        severity: "critical",
        message: target
          ? `[lookalike-tool-name] (Mixed-script homoglyph) Tool "${rawName}" uses non-ASCII homoglyph characters mimicking "${target}".`
          : `[lookalike-tool-name] (Mixed-script homoglyph) Tool "${rawName}" contains non-ASCII homoglyph characters.`,
        server: entry.serverName,
        tool: rawName,
        location: { file: entry.sourcePath, field: `${entry.fieldPrefix}.name` },
      });
      continue;
    }

    const skeleton = confusableSkeleton(rawName);
    let matchedTarget: string | undefined;

    for (const target of referencePool) {
      if (normalizeSeparators(target) === normalized) continue;
      if (isSimplePluralOrTense(rawName, target)) continue;

      if (confusableSkeleton(target) === skeleton) {
        matchedTarget = target;
        break;
      }

      if (normalized.length >= 6 && target.length >= 6 && editDistanceOne(normalized, normalizeSeparators(target))) {
        matchedTarget = target;
        break;
      }
    }

    if (matchedTarget !== undefined) {
      findings.push({
        ruleId: "MCP003",
        severity: "high",
        message: `[lookalike-tool-name] Tool "${rawName}" mimics tool name "${matchedTarget}".`,
        server: entry.serverName,
        tool: rawName,
        location: { file: entry.sourcePath, field: `${entry.fieldPrefix}.name` },
      });
    }
  }

  return findings;
}

export const mcp003Shadowing: Rule = {
  id: "MCP003",
  title: "Tool shadowing: duplicate, altering, or lookalike tool definitions",
  run(configs: ParsedConfig[]): Finding[] {
    const entries = collectToolEntries(configs);
    if (entries.length === 0) return [];
    return [
      ...detectDuplicateNames(entries),
      ...detectCrossServerShadowing(entries),
      ...detectLookalikeNames(entries),
    ];
  },
};
