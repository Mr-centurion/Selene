import { readFileSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { rules } from "./engine.js";
import { MCP002_INFO } from "./rules/mcp002-rugpull.js";
import type { Finding, Severity } from "./types.js";

export type SarifLevel = "error" | "warning" | "note";

export interface SarifRuleDescriptor {
  id: string;
  shortDescription: { text: string };
  defaultConfiguration: { level: SarifLevel };
  properties: {
    tags: string[];
    "security-severity": string;
  };
}

export interface SarifLocation {
  physicalLocation: {
    artifactLocation: { uri: string };
    region?: { startLine: number };
  };
  logicalLocations?: {
    name: string;
    fullyQualifiedName: string;
    kind: string;
  }[];
}

export interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: SarifLevel;
  message: { text: string };
  locations: SarifLocation[];
  partialFingerprints: Record<string, string>;
  properties: { severity: Severity };
}

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: {
    tool: {
      driver: {
        name: string;
        semanticVersion: string;
        rules: SarifRuleDescriptor[];
      };
    };
    results: SarifResult[];
  }[];
}

const SARIF_LEVEL: Record<Severity, SarifLevel> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "note",
};

const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: "9.5",
  high: "8.0",
  medium: "5.5",
  low: "3.0",
  info: "1.0",
};

const DEFAULT_RULE_SEVERITY: Record<string, Severity> = {
  MCP001: "critical",
  MCP002: "high",
  MCP003: "high",
  MCP004: "high",
  MCP005: "high",
  MCP006: "high",
  MCP007: "high",
  MCP008: "high",
};

export const RULE_CATALOG = [...rules.map(({ id, title }) => ({ id, title })), MCP002_INFO].sort(
  (a, b) => a.id.localeCompare(b.id),
);

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function toArtifactUri(filePath: string, cwd: string): string {
  const abs = resolve(cwd, filePath);
  const rel = relative(cwd, abs);
  if (rel.startsWith("..") || isAbsolute(rel)) {
    return pathToFileURL(abs).href;
  }
  return encodeURI(rel.split(sep).join("/"));
}

function findStartLine(
  filePath: string,
  finding: Finding,
  cache: Map<string, string | null>,
): number | undefined {
  let text = cache.get(filePath);
  if (text === undefined) {
    try {
      text = readFileSync(filePath, "utf8");
    } catch {
      text = null;
    }
    cache.set(filePath, text);
  }
  if (!text) return undefined;

  let baseIndex = -1;
  if (finding.tool) {
    const toolMatch = text.search(
      new RegExp(`"name"\\s*:\\s*${escapeRegExp(JSON.stringify(finding.tool))}`),
    );
    if (toolMatch >= 0) baseIndex = toolMatch;
  }
  if (baseIndex < 0 && finding.server) {
    const serverMatch = text.search(
      new RegExp(`${escapeRegExp(JSON.stringify(finding.server))}\\s*:`),
    );
    if (serverMatch >= 0) baseIndex = serverMatch;
  }

  let targetIndex = baseIndex;
  const leafKey = finding.location?.field
    ?.split(/[.[\]]/)
    .filter((k) => k !== "" && !/^\d+$/.test(k))
    .pop();

  if (leafKey) {
    const startFrom = baseIndex >= 0 ? baseIndex : 0;
    const relOffset = text
      .slice(startFrom)
      .search(new RegExp(`${escapeRegExp(JSON.stringify(leafKey))}\\s*:`));
    if (relOffset >= 0) {
      targetIndex = startFrom + relOffset;
    }
  }

  if (targetIndex < 0) return 1;
  return text.slice(0, targetIndex).split("\n").length;
}

/** Converts Selene findings into a SARIF 2.1.0 log object. */
export function toSarif(
  findings: readonly Finding[],
  options: { version?: string; cwd?: string } = {},
): SarifLog {
  const version = options.version ?? "0.1.0";
  const cwd = options.cwd ?? process.cwd();
  const fileCache = new Map<string, string | null>();
  const ruleIndexMap = new Map(RULE_CATALOG.map((r, i) => [r.id, i]));

  const sarifRules: SarifRuleDescriptor[] = RULE_CATALOG.map((rule) => {
    const defaultSev = DEFAULT_RULE_SEVERITY[rule.id] ?? "high";
    return {
      id: rule.id,
      shortDescription: { text: rule.title },
      defaultConfiguration: { level: SARIF_LEVEL[defaultSev] },
      properties: {
        tags: ["security", "mcp"],
        "security-severity": SECURITY_SEVERITY[defaultSev],
      },
    };
  });

  const results: SarifResult[] = findings.map((finding) => {
    const locations: SarifLocation[] = [];
    if (finding.location?.file) {
      const startLine =
        finding.location.line ?? findStartLine(finding.location.file, finding, fileCache);
      const fqName = [finding.server, finding.tool].filter(Boolean).join("/");
      locations.push({
        physicalLocation: {
          artifactLocation: { uri: toArtifactUri(finding.location.file, cwd) },
          ...(startLine !== undefined ? { region: { startLine } } : {}),
        },
        ...(fqName
          ? {
              logicalLocations: [
                {
                  name: finding.tool ?? finding.server ?? fqName,
                  fullyQualifiedName: fqName,
                  kind: finding.tool ? "function" : "module",
                },
              ],
            }
          : {}),
      });
    }

    return {
      ruleId: finding.ruleId,
      ruleIndex: ruleIndexMap.get(finding.ruleId) ?? -1,
      level: SARIF_LEVEL[finding.severity],
      message: { text: finding.message },
      locations,
      partialFingerprints: {
        "seleneFinding/v1": [
          finding.ruleId,
          finding.server ?? "",
          finding.tool ?? "",
          finding.location?.field ?? "",
        ].join(":"),
      },
      properties: { severity: finding.severity },
    };
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Selene",
            semanticVersion: version,
            rules: sarifRules,
          },
        },
        results,
      },
    ],
  };
}
