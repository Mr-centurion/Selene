import advisoriesData from "../../data/advisories.json" with { type: "json" };
import { extractServerPackages } from "../packages.js";
import type { Finding, ParsedConfig, Rule, ServerDef, Severity } from "../types.js";

interface AdvisoryRange {
  introduced?: string;
  fixed: string;
}

interface AdvisoryEntry {
  id: string;
  ecosystem: "npm" | "pypi";
  package: string;
  kind: "malicious" | "vulnerable";
  affected?: AdvisoryRange;
  severity: Severity;
  source: string;
  summary: string;
}

interface AdvisoryDatabase {
  lastUpdated: string;
  note: string;
  officialPackages: string[];
  advisories: AdvisoryEntry[];
}

const DB = advisoriesData as AdvisoryDatabase;
const OFFICIAL_PACKAGES = DB.officialPackages.map((p) => p.toLowerCase());
const OFFICIAL_SET = new Set(OFFICIAL_PACKAGES);
const OFFICIAL_UNSCOPED = OFFICIAL_PACKAGES.map((p) => p.slice(p.indexOf("/") + 1));

const EXACT_SEMVER = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/;

function parseSemver(version: string): { parts: [number, number, number]; prerelease: boolean } | undefined {
  const m = version.trim().match(EXACT_SEMVER);
  if (!m) return undefined;
  return {
    parts: [Number(m[1]), Number(m[2]), Number(m[3])],
    prerelease: Boolean(m[4]),
  };
}

export function compareSemver(a: string, b: string): number | undefined {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return undefined;
  for (let i = 0; i < 3; i++) {
    if (pa.parts[i]! !== pb.parts[i]!) {
      return pa.parts[i]! < pb.parts[i]! ? -1 : 1;
    }
  }
  if (pa.prerelease !== pb.prerelease) {
    return pa.prerelease ? -1 : 1;
  }
  return 0;
}

function isVersionAffected(version: string | undefined, range: AdvisoryRange | undefined): boolean {
  if (!range) return true;
  if (!version || version === "latest") return true;
  if (!parseSemver(version)) return true;

  if (range.introduced !== undefined) {
    const cmpIntro = compareSemver(version, range.introduced);
    if (cmpIntro === undefined || cmpIntro < 0) return false;
  }
  const cmpFixed = compareSemver(version, range.fixed);
  if (cmpFixed === undefined) return true;
  return cmpFixed < 0;
}

export function editDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[] = Array.from({ length: n + 1 }, (_, j) => j);

  for (let i = 1; i <= m; i++) {
    let prev = dp[0]!;
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j]!;
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[j] = Math.min(dp[j]! + 1, dp[j - 1]! + 1, prev + cost);
      prev = temp;
    }
  }
  return dp[n]!;
}

export function detectTyposquat(pkgName: string): string | undefined {
  const lower = pkgName.toLowerCase();
  if (OFFICIAL_SET.has(lower)) return undefined;

  for (const official of OFFICIAL_PACKAGES) {
    const dist = editDistance(lower, official);
    if (dist > 0 && dist <= 2) {
      return official;
    }
  }

  const slashIdx = lower.indexOf("/");
  const unscoped = slashIdx >= 0 ? lower.slice(slashIdx + 1) : lower;

  for (let i = 0; i < OFFICIAL_UNSCOPED.length; i++) {
    const officialSuffix = OFFICIAL_UNSCOPED[i]!;
    const dist = editDistance(unscoped, officialSuffix);
    if (dist <= 1) {
      return OFFICIAL_PACKAGES[i]!;
    }
  }

  return undefined;
}

function scanServer(server: ServerDef, sourcePath: string): Finding[] {
  if (server.disabled) return [];
  const findings: Finding[] = [];

  for (const pkg of extractServerPackages(server)) {
    const pkgLower = pkg.name.toLowerCase();

    for (const adv of DB.advisories) {
      if (adv.ecosystem !== pkg.ecosystem || adv.package.toLowerCase() !== pkgLower) continue;
      if (!isVersionAffected(pkg.version, adv.affected)) continue;

      const verLabel = pkg.version ? `@${pkg.version}` : " (unpinned)";
      findings.push({
        ruleId: "MCP007",
        severity: adv.severity,
        message: `[${adv.id}] Package "${pkg.name}${verLabel}" is ${adv.kind}: ${adv.summary} (advisories updated ${DB.lastUpdated}).`,
        server: server.name,
        location: { file: sourcePath, field: pkg.field },
      });
    }

    if (pkg.ecosystem === "npm") {
      const mimicOf = detectTyposquat(pkg.name);
      if (mimicOf !== undefined) {
        findings.push({
          ruleId: "MCP007",
          severity: "high",
          message: `Package "${pkg.name}" closely resembles official package "${mimicOf}" (possible typosquat).`,
          server: server.name,
          location: { file: sourcePath, field: pkg.field },
        });
      }
    }
  }

  return findings;
}

export const mcp007Advisories: Rule = {
  id: "MCP007",
  title: "Known-bad, vulnerable, or typosquatted MCP package",
  run(configs: ParsedConfig[]): Finding[] {
    return configs.flatMap((config) =>
      config.servers.flatMap((server) => scanServer(server, config.sourcePath)),
    );
  },
};
