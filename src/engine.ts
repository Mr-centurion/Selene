import { mcp001Poisoning } from "./rules/mcp001-poisoning.js";
import { mcp003Shadowing } from "./rules/mcp003-shadowing.js";
import { mcp004Scope } from "./rules/mcp004-scope.js";
import { mcp005Trifecta } from "./rules/mcp005-trifecta.js";
import { mcp006Secrets } from "./rules/mcp006-secrets.js";
import { mcp007Advisories } from "./rules/mcp007-advisories.js";
import { mcp008Sources } from "./rules/mcp008-sources.js";
import type { Finding, ParsedConfig, Rule, Severity } from "./types.js";

export const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

/** Registered security rules in rule ID order. */
export const rules: readonly Rule[] = [
  mcp001Poisoning,
  mcp003Shadowing,
  mcp004Scope,
  mcp005Trifecta,
  mcp006Secrets,
  mcp007Advisories,
  mcp008Sources,
];

export type RiskLevel = Severity | "none";

export interface RiskSummary {
  score: number;
  level: RiskLevel;
}

const RISK_WEIGHTS: Record<Severity, number> = {
  critical: 50,
  high: 30,
  medium: 15,
  low: 5,
  info: 1,
};

export function computeRiskScore(findings: readonly Finding[]): RiskSummary {
  if (findings.length === 0) {
    return { score: 0, level: "none" };
  }
  const total = findings.reduce((sum, f) => sum + RISK_WEIGHTS[f.severity], 0);
  const score = Math.min(100, total);
  let highest: Severity = findings[0]!.severity;
  for (const f of findings) {
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[highest]) {
      highest = f.severity;
    }
  }
  return { score, level: highest };
}

export function isSeverity(value: string): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value);
}

export function severityAtLeast(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}

export function sortFindings(findings: readonly Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const rankDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (rankDiff !== 0) return rankDiff;
    return (
      a.ruleId.localeCompare(b.ruleId) ||
      (a.server ?? "").localeCompare(b.server ?? "") ||
      (a.tool ?? "").localeCompare(b.tool ?? "") ||
      (a.location?.field ?? "").localeCompare(b.location?.field ?? "") ||
      a.message.localeCompare(b.message)
    );
  });
}

export function runRules(
  configs: ParsedConfig[],
  activeRules: readonly Rule[] = rules,
): Finding[] {
  const raw = activeRules.flatMap((rule) => rule.run(configs));
  return sortFindings(raw);
}

export function hasFailures(
  findings: readonly Finding[],
  failOn: Severity = "high",
): boolean {
  return findings.some((finding) => severityAtLeast(finding.severity, failOn));
}
