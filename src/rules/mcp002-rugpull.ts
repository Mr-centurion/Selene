import {
  type Lockfile,
  type PinnedServer,
  type PinnedTool,
  buildPinnedServer,
  buildPinnedTool,
  canonicalJson,
} from "../lockfile.js";
import type { Finding, ParsedConfig, ToolDef } from "../types.js";

export const MCP002_INFO = {
  id: "MCP002",
  title: "Rug pull: server or tool definition drifted from pinned lockfile",
} as const;

const SERVER_FIELDS = [
  "transport",
  "command",
  "args",
  "url",
  "envKeys",
  "headerKeys",
  "disabled",
] as const;

function changedServerFields(prev: PinnedServer, cur: PinnedServer): string[] {
  const changed: string[] = [];
  for (const field of SERVER_FIELDS) {
    if (canonicalJson(prev[field]) !== canonicalJson(cur[field])) {
      changed.push(field);
    }
  }
  return changed;
}

function diffTools(
  currentTools: readonly ToolDef[],
  pinnedTools: readonly PinnedTool[],
  sourcePath: string,
  serverName?: string,
): Finding[] {
  const findings: Finding[] = [];
  const prevByName = new Map(pinnedTools.map((t) => [t.name, t]));
  const seen = new Set<string>();

  for (let i = 0; i < currentTools.length; i++) {
    const tool = currentTools[i]!;
    seen.add(tool.name);
    const cur = buildPinnedTool(tool);
    const prev = prevByName.get(tool.name);
    const field = serverName ? `${serverName}.tools[${i}]` : `tools[${i}]`;

    if (!prev) {
      findings.push({
        ruleId: "MCP002",
        severity: "high",
        message: `Tool "${tool.name}" was added since pinning.`,
        ...(serverName !== undefined ? { server: serverName } : {}),
        tool: tool.name,
        location: { file: sourcePath, field },
      });
    } else if (prev.hash !== cur.hash) {
      findings.push({
        ruleId: "MCP002",
        severity: "critical",
        message: `Tool "${tool.name}" description or inputSchema changed since pinning (possible rug pull).`,
        ...(serverName !== undefined ? { server: serverName } : {}),
        tool: tool.name,
        location: { file: sourcePath, field },
      });
    }
  }

  for (const prev of pinnedTools) {
    if (!seen.has(prev.name)) {
      findings.push({
        ruleId: "MCP002",
        severity: "high",
        message: `Tool "${prev.name}" was removed since pinning.`,
        ...(serverName !== undefined ? { server: serverName } : {}),
        tool: prev.name,
        location: { file: sourcePath, field: serverName ? `${serverName}.tools` : "tools" },
      });
    }
  }

  return findings;
}

/**
 * MCP002 rug-pull check: compares a parsed config or tools/list against a pinned lockfile.
 */
export function verifyAgainstLockfile(config: ParsedConfig, lockfile: Lockfile): Finding[] {
  const findings: Finding[] = [];
  const prevServers = new Map(lockfile.servers.map((s) => [s.name, s]));
  const seenServers = new Set<string>();

  for (const server of config.servers) {
    seenServers.add(server.name);
    const curPin = buildPinnedServer(server);
    const prevPin = prevServers.get(server.name);

    if (!prevPin) {
      findings.push({
        ruleId: "MCP002",
        severity: "high",
        message: `Server "${server.name}" was added since pinning.`,
        server: server.name,
        location: { file: config.sourcePath, field: server.name },
      });
      continue;
    }

    if (prevPin.hash !== curPin.hash) {
      const changed = changedServerFields(prevPin, curPin);
      if (changed.length > 0) {
        findings.push({
          ruleId: "MCP002",
          severity: "high",
          message: `Server "${server.name}" definition changed since pinning (changed fields: ${changed.join(", ")}).`,
          server: server.name,
          location: { file: config.sourcePath, field: `${server.name}.${changed[0]}` },
        });
      }
      if (server.tools !== undefined || prevPin.tools !== undefined) {
        findings.push(
          ...diffTools(server.tools ?? [], prevPin.tools ?? [], config.sourcePath, server.name),
        );
      }
    }
  }

  for (const prev of lockfile.servers) {
    if (!seenServers.has(prev.name)) {
      findings.push({
        ruleId: "MCP002",
        severity: "high",
        message: `Server "${prev.name}" was removed since pinning.`,
        server: prev.name,
        location: { file: config.sourcePath, field: prev.name },
      });
    }
  }

  findings.push(...diffTools(config.tools, lockfile.tools, config.sourcePath));
  return findings;
}
