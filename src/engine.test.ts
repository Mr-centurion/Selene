import { describe, expect, it } from "vitest";
import { hasFailures, rules, runRules, severityAtLeast, sortFindings } from "./engine.js";
import { parseConfig } from "./parsers.js";
import type { Finding } from "./types.js";

describe("rule engine", () => {
  it("registers MCP001, MCP003, MCP004, MCP006, and MCP008", () => {
    expect(rules.map((r) => r.id)).toEqual(["MCP001", "MCP003", "MCP004", "MCP006", "MCP008"]);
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
