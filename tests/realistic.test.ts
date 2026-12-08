import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { runRules } from "../src/engine.js";
import { parseConfig } from "../src/parsers.js";
import type { RuleId } from "../src/types.js";

interface RealisticCase {
  relPath: string;
  expectedRules: RuleId[];
}

const REALISTIC_CASES: RealisticCase[] = [
  { relPath: "01-filesystem.json", expectedRules: [] },
  { relPath: "02-github.json", expectedRules: ["MCP008"] },
  { relPath: "03-playwright.json", expectedRules: [] },
  { relPath: "04-postgres.json", expectedRules: [] },
  { relPath: "05-slack.json", expectedRules: [] },
  { relPath: "06-brave-search.json", expectedRules: ["MCP008"] },
  { relPath: "07-remote-https.json", expectedRules: [] },
  { relPath: "08-docker-sqlite.json", expectedRules: [] },
  { relPath: "09-vscode-inputs/.vscode/mcp.json", expectedRules: [] },
  { relPath: "10-mixed-multi-server.json", expectedRules: ["MCP008"] },
];

describe("corpus/realistic synthetic configs", () => {
  it.each(REALISTIC_CASES)(
    "scans $relPath with expected rules $expectedRules",
    ({ relPath, expectedRules }) => {
      const fullPath = path.resolve(process.cwd(), "corpus/realistic", relPath);
      const raw = readFileSync(fullPath, "utf8");
      const parsed = parseConfig(raw, fullPath);
      const findings = runRules([parsed]);
      expect(findings.map((f) => f.ruleId)).toEqual(expectedRules);
    },
  );
});
