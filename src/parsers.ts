import type {
  ClientKind,
  ParsedConfig,
  ServerDef,
  ToolDef,
  Transport,
} from "./types.js";

/** Error thrown when an MCP config or tools/list payload cannot be parsed. */
export class ConfigParseError extends Error {
  readonly sourcePath: string;
  readonly line?: number;
  readonly column?: number;

  constructor(
    message: string,
    sourcePath: string,
    coords?: { line: number; column: number },
  ) {
    super(message);
    this.name = "ConfigParseError";
    this.sourcePath = sourcePath;
    if (coords !== undefined) {
      this.line = coords.line;
      this.column = coords.column;
    }
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Strips `//` line comments, `/* ... *\/` block comments, and trailing commas
 * from JSONC text while keeping string literals (including `"https://..."`) intact.
 */
export function stripJsonc(input: string): string {
  const withoutComments = stripComments(input);
  return stripTrailingCommas(withoutComments);
}

function stripComments(input: string): string {
  let out = "";
  let inString = false;
  let escaped = false;
  let line = 1;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    const next = input[i + 1];

    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      if (ch === "\n") line++;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === "/" && next === "/") {
      i += 2;
      while (i < input.length && input[i] !== "\n" && input[i] !== "\r") {
        i++;
      }
      if (i < input.length) {
        out += input[i];
        if (input[i] === "\n") line++;
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      const startLine = line;
      i += 2;
      let closed = false;
      while (i < input.length) {
        const cur = input[i]!;
        if (cur === "*" && input[i + 1] === "/") {
          i++;
          closed = true;
          break;
        }
        if (cur === "\n") {
          out += "\n";
          line++;
        }
        i++;
      }
      if (!closed) {
        throw new ConfigParseError(
          `Unterminated block comment starting at line ${startLine}.`,
          "<input>",
          { line: startLine, column: 1 },
        );
      }
      continue;
    }

    if (ch === "\n") line++;
    out += ch;
  }

  return out;
}

function stripTrailingCommas(input: string): string {
  let out = "";
  let inString = false;
  let escaped = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;

    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === ",") {
      let j = i + 1;
      while (j < input.length && /\s/.test(input[j]!)) {
        j++;
      }
      const nextToken = input[j];
      if (nextToken === "}" || nextToken === "]") {
        continue;
      }
    }

    out += ch;
  }

  return out;
}

function offsetToCoords(text: string, offset: number): { line: number; column: number } {
  const clamped = Math.max(0, Math.min(offset, text.length));
  const prefix = text.slice(0, clamped);
  const lines = prefix.split("\n");
  return {
    line: lines.length,
    column: (lines[lines.length - 1]?.length ?? 0) + 1,
  };
}

function parseJsonText(text: string, sourcePath: string): unknown {
  if (text.trim().length === 0) {
    throw new ConfigParseError(`Invalid JSON in "${sourcePath}": input is empty.`, sourcePath, {
      line: 1,
      column: 1,
    });
  }

  let cleaned: string;
  try {
    cleaned = stripJsonc(text);
  } catch (err) {
    if (err instanceof ConfigParseError) {
      const coords =
        err.line !== undefined && err.column !== undefined
          ? { line: err.line, column: err.column }
          : undefined;
      throw new ConfigParseError(
        `Invalid JSONC in "${sourcePath}": ${err.message}`,
        sourcePath,
        coords,
      );
    }
    throw err;
  }

  try {
    return JSON.parse(cleaned);
  } catch (err) {
    const syntax = err as SyntaxError;
    const posMatch = syntax.message.match(/position\s+(\d+)/i);
    const coords = posMatch?.[1]
      ? offsetToCoords(cleaned, Number(posMatch[1]))
      : undefined;
    const where = coords ? ` (line ${coords.line}, column ${coords.column})` : "";
    throw new ConfigParseError(
      `Invalid JSON in "${sourcePath}"${where}: ${syntax.message}`,
      sourcePath,
      coords,
    );
  }
}

export function detectClientByPath(sourcePath: string): ClientKind | undefined {
  const normalized = sourcePath.replace(/\\/g, "/").toLowerCase();
  const segments = normalized.split("/").filter(Boolean);
  const base = segments.at(-1) ?? "";
  const dirs = segments.slice(0, -1);

  // 1. Exact client-specific filenames (most specific; immune to parent folder names).
  if (base === "claude_desktop_config.json") {
    return "claude-desktop";
  }
  if (base === ".mcp.json" || base === ".claude.json") {
    return "claude-code";
  }
  if (base === "mcp_config.json") {
    return "windsurf";
  }

  // 2. Exact client directory segments, checked innermost-first.
  for (let i = dirs.length - 1; i >= 0; i--) {
    const dir = dirs[i];
    if (dir === ".vscode") return "vscode";
    if (dir === ".cursor") return "cursor";
    if (dir === ".codeium" || dir === "windsurf") return "windsurf";
  }

  return undefined;
}

function extractRawTools(raw: unknown): unknown[] | undefined {
  if (Array.isArray(raw)) return raw;
  if (!isRecord(raw)) return undefined;
  if (Array.isArray(raw.tools)) return raw.tools;
  if (isRecord(raw.result) && Array.isArray(raw.result.tools)) return raw.result.tools;
  return undefined;
}

function extractServerMap(
  raw: Record<string, unknown>,
): { kind: "vscode" | "mcpServers"; servers: Record<string, unknown> } | undefined {
  if (isRecord(raw.servers)) {
    return { kind: "vscode", servers: raw.servers };
  }
  if (isRecord(raw.mcp) && isRecord(raw.mcp.servers)) {
    return { kind: "vscode", servers: raw.mcp.servers };
  }
  if (isRecord(raw.mcpServers)) {
    return { kind: "mcpServers", servers: raw.mcpServers };
  }
  return undefined;
}

function hasServerUrl(servers: Record<string, unknown>): boolean {
  return Object.values(servers).some((entry) => isRecord(entry) && "serverUrl" in entry);
}

function parseStringArray(
  value: unknown,
  field: string,
  serverName: string,
  sourcePath: string,
): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    throw new ConfigParseError(
      `Invalid "${field}" for server "${serverName}" in "${sourcePath}": expected an array of strings.`,
      sourcePath,
    );
  }
  return value;
}

function parseStringMap(
  value: unknown,
  field: string,
  serverName: string,
  sourcePath: string,
): Record<string, string> | undefined {
  if (value === undefined) return undefined;
  if (!isRecord(value) || !Object.values(value).every((v) => typeof v === "string")) {
    throw new ConfigParseError(
      `Invalid "${field}" for server "${serverName}" in "${sourcePath}": expected an object mapping strings to strings.`,
      sourcePath,
    );
  }
  return value as Record<string, string>;
}

function resolveTransport(
  entry: Record<string, unknown>,
  command: string | undefined,
  url: string | undefined,
): Transport {
  const declared = entry.type ?? entry.transport;
  if (typeof declared === "string") {
    const normalized = declared.toLowerCase();
    if (normalized === "stdio") return "stdio";
    if (normalized === "sse") return "sse";
    if (normalized === "http" || normalized === "streamable-http" || normalized === "streamablehttp") {
      return "http";
    }
    return "unknown";
  }
  if (command !== undefined) return "stdio";
  if (url !== undefined) return "http";
  return "unknown";
}

function parseServerDef(
  name: string,
  entry: unknown,
  sourcePath: string,
): ServerDef {
  if (!isRecord(entry)) {
    throw new ConfigParseError(
      `Invalid server "${name}" in "${sourcePath}": expected an object.`,
      sourcePath,
    );
  }

  const command = typeof entry.command === "string" ? entry.command : undefined;
  const rawUrl = entry.url ?? entry.serverUrl;
  const url = typeof rawUrl === "string" ? rawUrl : undefined;
  const args = parseStringArray(entry.args, "args", name, sourcePath);
  const env = parseStringMap(entry.env, "env", name, sourcePath);
  const headers = parseStringMap(entry.headers, "headers", name, sourcePath);
  const disabled = typeof entry.disabled === "boolean" ? entry.disabled : undefined;
  const tools = Array.isArray(entry.tools)
    ? entry.tools.map((tool, index) => parseToolDef(tool, index, sourcePath))
    : undefined;
  const transport = resolveTransport(entry, command, url);

  return {
    name,
    transport,
    ...(command !== undefined ? { command } : {}),
    ...(args !== undefined ? { args } : {}),
    ...(url !== undefined ? { url } : {}),
    ...(env !== undefined ? { env } : {}),
    ...(headers !== undefined ? { headers } : {}),
    ...(tools !== undefined ? { tools } : {}),
    ...(disabled !== undefined ? { disabled } : {}),
    raw: entry,
  };
}

function parseToolDef(entry: unknown, index: number, sourcePath: string): ToolDef {
  if (!isRecord(entry) || typeof entry.name !== "string" || entry.name.trim() === "") {
    throw new ConfigParseError(
      `Invalid tool at index ${index} in "${sourcePath}": expected an object with a non-empty string "name".`,
      sourcePath,
    );
  }
  if (entry.description !== undefined && typeof entry.description !== "string") {
    throw new ConfigParseError(
      `Invalid tool "${entry.name}" in "${sourcePath}": "description" must be a string.`,
      sourcePath,
    );
  }
  return {
    name: entry.name,
    ...(typeof entry.title === "string" ? { title: entry.title } : {}),
    ...(typeof entry.description === "string" ? { description: entry.description } : {}),
    ...(isRecord(entry.inputSchema) ? { inputSchema: entry.inputSchema } : {}),
    ...(isRecord(entry.annotations) ? { annotations: entry.annotations } : {}),
    raw: entry,
  };
}

/**
 * Parses an MCP client config (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf)
 * or raw `tools/list` JSON (`{tools:[]}`, `{result:{tools:[]}}`, or `[...]`).
 */
export function parseConfig(text: string, sourcePath: string): ParsedConfig {
  const raw = parseJsonText(text, sourcePath);

  const rawTools = extractRawTools(raw);
  if (rawTools !== undefined) {
    const tools = rawTools.map((tool, index) => parseToolDef(tool, index, sourcePath));
    const serverName =
      isRecord(raw) && typeof raw.serverName === "string" && raw.serverName.trim() !== ""
        ? raw.serverName
        : undefined;
    return {
      client: "tools-list",
      sourcePath,
      ...(serverName !== undefined ? { serverName } : {}),
      servers: [],
      tools,
      raw,
    };
  }

  if (!isRecord(raw)) {
    throw new ConfigParseError(
      `Unrecognized MCP config in "${sourcePath}": expected a JSON object or tools array.`,
      sourcePath,
    );
  }

  const extracted = extractServerMap(raw);
  if (!extracted) {
    throw new ConfigParseError(
      `Unrecognized MCP config in "${sourcePath}": expected "mcpServers", "servers", or "tools".`,
      sourcePath,
    );
  }

  const pathClient = detectClientByPath(sourcePath);
  let client: ClientKind;
  if (extracted.kind === "vscode") {
    client = "vscode";
  } else if (pathClient !== undefined) {
    client = pathClient;
  } else if (hasServerUrl(extracted.servers)) {
    client = "windsurf";
  } else {
    client = "claude-desktop";
  }

  const servers = Object.entries(extracted.servers).map(([name, entry]) =>
    parseServerDef(name, entry, sourcePath),
  );

  return {
    client,
    sourcePath,
    servers,
    tools: [],
    raw,
  };
}
