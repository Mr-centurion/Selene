import { describe, expect, it } from "vitest";
import { computeRiskScore, hasFailures, rules, runRules, severityAtLeast, sortFindings } from "./engine.js";
import { parseConfig } from "./parsers.js";
import type { Finding } from "./types.js";

describe("rule engine", () => {
  it("registers MCP001, MCP003, MCP004, MCP005, MCP006, MCP007, and MCP008", () => {
    expect(rules.map((r) => r.id)).toEqual([
      "MCP001",
      "MCP003",
      "MCP004",
      "MCP005",
      "MCP006",
      "MCP007",
      "MCP008",
    ]);
  });

  it("computes bounded risk score (0-100) and severity mapping", () => {
    expect(computeRiskScore([])).toEqual({ score: 0, level: "none" });
    expect(computeRiskScore([{ ruleId: "MCP001", severity: "low", message: "x" }])).toEqual({
      score: 5,
      level: "low",
    });
    expect(computeRiskScore([{ ruleId: "MCP001", severity: "medium", message: "x" }])).toEqual({
      score: 15,
      level: "medium",
    });
    expect(computeRiskScore([{ ruleId: "MCP005", severity: "high", message: "x" }])).toEqual({
      score: 30,
      level: "high",
    });
    expect(
      computeRiskScore([
        { ruleId: "MCP001", severity: "medium", message: "a" },
        { ruleId: "MCP003", severity: "medium", message: "b" },
      ]),
    ).toEqual({ score: 30, level: "medium" });
    expect(
      computeRiskScore([
        { ruleId: "MCP001", severity: "critical", message: "a" },
        { ruleId: "MCP004", severity: "critical", message: "b" },
        { ruleId: "MCP006", severity: "high", message: "c" },
      ]),
    ).toEqual({ score: 100, level: "critical" });
  });

  it("sorts findings from critical down to info", () => {
    const unsorted: Finding[] = [
      { ruleId: "MCP008", severity: "low", message: "low" },
      { ruleId: "MCP006", severity: "critical", message: "crit" },
      { ruleId: "MCP004", severity: "high", message: "high" },
      { ruleId: "MCP008", severity: "medium", message: "med" },
    ];
    expect(sortFindings(unsorted).map((f) => f.severity)).toEqual([
      "critical",
      "high",
      "medium",
      "low",
    ]);
  });

  it("evaluates severity thresholds for --fail-on", () => {
    expect(severityAtLeast("critical", "high")).toBe(true);
    expect(severityAtLeast("high", "high")).toBe(true);
    expect(severityAtLeast("medium", "high")).toBe(false);

    const cfg = parseConfig(
      JSON.stringify({
        mcpServers: {
          bad: {
            command: "npx",
            args: ["-y", "some-mcp", "/"],
          },
        },
      }),
      "test.json",
    );
    const findings = runRules([cfg]);
    expect(findings[0]?.severity).toBe("critical");
    expect(hasFailures(findings, "critical")).toBe(true);
    expect(hasFailures(findings, "high")).toBe(true);
  });
});
