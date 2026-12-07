import { createHash } from "node:crypto";
import { redactArgsSecrets } from "./rules/mcp006-secrets.js";
import type { ClientKind, ParsedConfig, ServerDef, ToolDef, Transport } from "./types.js";

export interface PinnedTool {
  name: string;
  hash: string;
}

export interface PinnedServer {
  name: string;
  transport: Transport;
  command?: string;
  args?: string[];
  url?: string;
  envKeys?: string[];
  headerKeys?: string[];
  disabled?: boolean;
  tools?: PinnedTool[];
  hash: string;
}

export interface Lockfile {
  version: 1;
  client: ClientKind;
  servers: PinnedServer[];
  tools: PinnedTool[];
}

const HASH_PATTERN = /^sha256:[0-9a-f]{64}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Deterministic key-sorted JSON serialization for canonical hashing. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
  return `{${entries.join(",")}}`;
}

export function sha256Hex(text: string): string {
  return `sha256:${createHash("sha256").update(text, "utf8").digest("hex")}`;
}

/** Strips username and password from URL userinfo while keeping scheme/host/path/query. */
export function stripUrlUserinfo(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) {
      parsed.username = "";
      parsed.password = "";
      return parsed.toString();
    }
    return rawUrl;
  } catch {
    return rawUrl.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/@\s]+@/i, "$1");
  }
}

export function buildPinnedTool(tool: ToolDef): PinnedTool {
  const canonical = {
    name: tool.name,
    description: tool.description ?? null,
    inputSchema: tool.inputSchema ?? null,
  };
  return {
    name: tool.name,
    hash: sha256Hex(canonicalJson(canonical)),
  };
}

export function buildPinnedServer(server: ServerDef): PinnedServer {
  const safeArgs = server.args !== undefined ? redactArgsSecrets(server.args) : undefined;
  const safeUrl = server.url !== undefined ? stripUrlUserinfo(server.url) : undefined;
  const envKeys = server.env !== undefined ? Object.keys(server.env).sort() : undefined;
  const headerKeys = server.headers !== undefined ? Object.keys(server.headers).sort() : undefined;
  const pinnedTools =
    server.tools !== undefined
      ? [...server.tools].map(buildPinnedTool).sort((a, b) => a.name.localeCompare(b.name))
      : undefined;

  const definition = {
    name: server.name,
    transport: server.transport,
    ...(server.command !== undefined ? { command: server.command } : {}),
    ...(safeArgs !== undefined ? { args: safeArgs } : {}),
    ...(safeUrl !== undefined ? { url: safeUrl } : {}),
    ...(envKeys !== undefined ? { envKeys } : {}),
    ...(headerKeys !== undefined ? { headerKeys } : {}),
    ...(server.disabled !== undefined ? { disabled: server.disabled } : {}),
    ...(pinnedTools !== undefined ? { tools: pinnedTools } : {}),
  };

  return {
    ...definition,
    hash: sha256Hex(canonicalJson(definition)),
  };
}

/** Creates a secret-free lockfile snapshot for a parsed config or tools list. */
export function createLockfile(config: ParsedConfig): Lockfile {
  const servers = [...config.servers]
    .map(buildPinnedServer)
    .sort((a, b) => a.name.localeCompare(b.name));
  const tools = [...config.tools]
    .map(buildPinnedTool)
    .sort((a, b) => a.name.localeCompare(b.name));

  return {
    version: 1,
    client: config.client,
    servers,
    tools,
  };
}

function validatePinnedTools(rawTools: unknown, context: string): PinnedTool[] {
  if (!Array.isArray(rawTools)) {
    throw new Error(`Invalid lockfile: expected "${context}" to be an array.`);
  }
  return rawTools.map((item, i) => {
    if (!isRecord(item) || typeof item.name !== "string" || typeof item.hash !== "string" || !HASH_PATTERN.test(item.hash)) {
      throw new Error(`Invalid lockfile tool entry at ${context}[${i}].`);
    }
    return { name: item.name, hash: item.hash };
  });
}

export function parseLockfile(raw: unknown): Lockfile {
  if (!isRecord(raw) || raw.version !== 1 || typeof raw.client !== "string") {
    throw new Error('Invalid lockfile: expected { "version": 1, "client": ..., "servers": [...], "tools": [...] }.');
  }
  if (!Array.isArray(raw.servers)) {
    throw new Error('Invalid lockfile: expected "servers" array.');
  }
  const servers: PinnedServer[] = raw.servers.map((entry, i) => {
    if (
      !isRecord(entry) ||
      typeof entry.name !== "string" ||
      typeof entry.transport !== "string" ||
      typeof entry.hash !== "string" ||
      !HASH_PATTERN.test(entry.hash)
    ) {
      throw new Error(`Invalid lockfile server entry at servers[${i}].`);
    }
    const tools = entry.tools !== undefined ? validatePinnedTools(entry.tools, `servers[${i}].tools`) : undefined;
    return {
      name: entry.name,
      transport: entry.transport as Transport,
      ...(typeof entry.command === "string" ? { command: entry.command } : {}),
      ...(Array.isArray(entry.args) ? { args: entry.args.filter((a): a is string => typeof a === "string") } : {}),
      ...(typeof entry.url === "string" ? { url: entry.url } : {}),
      ...(Array.isArray(entry.envKeys) ? { envKeys: entry.envKeys.filter((k): k is string => typeof k === "string") } : {}),
      ...(Array.isArray(entry.headerKeys) ? { headerKeys: entry.headerKeys.filter((k): k is string => typeof k === "string") } : {}),
      ...(typeof entry.disabled === "boolean" ? { disabled: entry.disabled } : {}),
      ...(tools !== undefined ? { tools } : {}),
      hash: entry.hash,
    };
  });

  const tools = validatePinnedTools(raw.tools, "tools");
  return {
    version: 1,
    client: raw.client as ClientKind,
    servers,
    tools,
  };
}
