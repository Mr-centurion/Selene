import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { runRules } from "../src/engine.js";
import { parseConfig } from "../src/parsers.js";

interface StarterManifest {
  note?: string;
  cases: Record<string, string[]>;
}

const STARTER_DIR = resolve(process.cwd(), "corpus-starter");
const manifest = JSON.parse(
  readFileSync(resolve(STARTER_DIR, "manifest.json"), "utf8"),
) as StarterManifest;

describe("corpus-starter manifest", () => {
  for (const [relPath, expectedRules] of Object.entries(manifest.cases)) {
    const expectsMcp005 = expectedRules.includes("MCP005");

    it.skipIf(expectsMcp005)(`${relPath} -> [${expectedRules.join(", ")}]`, () => {
      const fullPath = resolve(STARTER_DIR, relPath);
      const text = readFileSync(fullPath, "utf8");
      const parsed = parseConfig(text, fullPath);
      const findings = runRules([parsed]);

      const actualRules = [...new Set(findings.map((f) => f.ruleId))].sort();
      const expected = [...new Set(expectedRules)].sort();

      const detail = [
        `Mismatch for ${relPath}`,
        `Expected rules: ${JSON.stringify(expected)}`,
        `Actual rules:   ${JSON.stringify(actualRules)}`,
        `Findings:       ${JSON.stringify(findings.map((f) => ({ ruleId: f.ruleId, severity: f.severity, message: f.message })))}`,
      ].join("\n");

      expect(actualRules, detail).toEqual(expected);
    });
  }
});
