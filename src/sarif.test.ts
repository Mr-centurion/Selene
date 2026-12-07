import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runCli } from "./cli.js";
import { runRules } from "./engine.js";
import { parseConfig } from "./parsers.js";
import { RULE_CATALOG, type SarifLog, toSarif } from "./sarif.js";

describe("SARIF 2.1.0 output", () => {
  const temps: string[] = [];

  afterEach(() => {
    vi.restoreAllMocks();
    for (const dir of temps.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("produces valid SARIF 2.1.0 structure with all rule IDs and file/line locations", () => {
    const cfg = parseConfig(
      JSON.stringify(
        {
          mcpServers: {
            aws: {
              command: "npx",
              args: ["-y", "@example/aws@1.0.0"],
              env: { AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE" },
            },
          },
        },
        null,
        2,
      ),
      "corpus/malicious/configs/secret-aws-key.json",
    );

    const findings = runRules([cfg]);
    const log = toSarif(findings, { version: "0.1.0" });

    expect(log.$schema).toBe("https://json.schemastore.org/sarif-2.1.0.json");
    expect(log.version).toBe("2.1.0");
    expect(log.runs).toHaveLength(1);

    const driver = log.runs[0]!.tool.driver;
    expect(driver.name).toBe("Selene");
    expect(driver.rules.map((r) => r.id)).toEqual(RULE_CATALOG.map((r) => r.id));
    expect(driver.rules.map((r) => r.id)).toContain("MCP002");

    const results = log.runs[0]!.results;
    expect(results).toHaveLength(1);
    expect(results[0]).toMatchObject({
      ruleId: "MCP006",
      level: "error",
    });
    expect(results[0]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
      "corpus/malicious/configs/secret-aws-key.json",
    );
    expect(results[0]?.locations[0]?.physicalLocation.region?.startLine).toBeGreaterThan(1);
  });

  it("supports --format sarif on both `selene scan` and `selene verify`", () => {
    const dir = mkdtempSync(join(tmpdir(), "selene-sarif-"));
    temps.push(dir);
    const cfgPath = join(dir, ".mcp.json");
    const lockPath = join(dir, "selene.lock.json");

    writeFileSync(
      cfgPath,
      JSON.stringify({
        mcpServers: {
          fs: { command: "npx", args: ["-y", "@example/fs@1.0.0", "/tmp/work"] },
        },
      }),
    );

    vi.spyOn(console, "log").mockImplementation(() => {});
    expect(runCli(["pin", cfgPath, "--out", lockPath])).toBe(0);

    writeFileSync(
      cfgPath,
      JSON.stringify({
        mcpServers: {
          fs: { command: "npx", args: ["-y", "@example/fs@1.0.0", "/"] },
        },
      }),
    );

    const scanOut: string[] = [];
    vi.restoreAllMocks();
    vi.spyOn(console, "log").mockImplementation((m?: unknown) => scanOut.push(String(m ?? "")));
    expect(runCli(["scan", cfgPath, "--format", "sarif"])).toBe(1);
    const scanSarif = JSON.parse(scanOut.join("\n")) as SarifLog;
    expect(scanSarif.version).toBe("2.1.0");
    expect(scanSarif.runs[0]!.results.some((r) => r.ruleId === "MCP004")).toBe(true);

    const verifyOut: string[] = [];
    vi.restoreAllMocks();
    vi.spyOn(console, "log").mockImplementation((m?: unknown) => verifyOut.push(String(m ?? "")));
    expect(runCli(["verify", cfgPath, "--lock", lockPath, "--format", "sarif"])).toBe(1);
    const verifySarif = JSON.parse(verifyOut.join("\n")) as SarifLog;
    expect(verifySarif.version).toBe("2.1.0");
    expect(verifySarif.runs[0]!.results.some((r) => r.ruleId === "MCP002")).toBe(true);
  });
});
