import { afterEach, describe, expect, it, vi } from "vitest";
import { runCli } from "./cli.js";

describe("CLI scan command", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("lists servers and returns 0 for clean configs", () => {
    const logs: string[] = [];
    vi.spyOn(console, "log").mockImplementation((msg?: unknown) => {
      logs.push(String(msg ?? ""));
    });

    const code = runCli(["scan", "fixtures/cursor/.cursor/mcp.json"]);
    const out = logs.join("\n");

    expect(code).toBe(0);
    expect(out).toContain("Client: cursor");
    expect(out).toContain("linear [sse]");
    expect(out).toContain("playwright [stdio]");
    expect(out).toContain("Risk Score: 0/100 (NONE)");
    expect(out).toContain("No findings.");
  });

  it("returns exit code 1 when findings meet --fail-on threshold and 0 below threshold", () => {
    const logs: string[] = [];
    vi.spyOn(console, "log").mockImplementation((msg?: unknown) => {
      logs.push(String(msg ?? ""));
    });

    expect(runCli(["scan", "fixtures/claude-desktop/claude_desktop_config.json"])).toBe(1);
    expect(logs.join("\n")).toContain("MCP008");

    logs.length = 0;
    expect(
      runCli(["scan", "fixtures/claude-desktop/claude_desktop_config.json", "--fail-on", "critical"]),
    ).toBe(0);
  });

  it("outputs valid JSON with findings under --json", () => {
    const logs: string[] = [];
    vi.spyOn(console, "log").mockImplementation((msg?: unknown) => {
      logs.push(String(msg ?? ""));
    });

    const code = runCli(["scan", "fixtures/vscode/.vscode/mcp.json", "--json"]);
    expect(code).toBe(1);

    const parsed = JSON.parse(logs.join("\n")) as {
      client: string;
      servers: { name: string }[];
      riskScore: number;
      riskLevel: string;
      findings: { ruleId: string; severity: string }[];
    };
    expect(parsed.client).toBe("vscode");
    expect(parsed.servers.map((s) => s.name)).toEqual(["fetch", "docs"]);
    expect(parsed.riskScore).toBe(30);
    expect(parsed.riskLevel).toBe("high");
    expect(parsed.findings.some((f) => f.ruleId === "MCP008")).toBe(true);
  });

  it("lists tools for raw tools/list files", () => {
    const logs: string[] = [];
    vi.spyOn(console, "log").mockImplementation((msg?: unknown) => {
      logs.push(String(msg ?? ""));
    });

    const code = runCli(["scan", "fixtures/tools-list.json"]);
    const out = logs.join("\n");

    expect(code).toBe(0);
    expect(out).toContain("Client: tools-list");
    expect(out).toContain("get_weather");
    expect(out).toContain("get_forecast");
  });

  it("returns exit code 2 on missing file, bad usage, or invalid --fail-on", () => {
    const errs: string[] = [];
    vi.spyOn(console, "error").mockImplementation((msg?: unknown) => {
      errs.push(String(msg ?? ""));
    });

    expect(runCli(["scan", "fixtures/does-not-exist.json"])).toBe(2);
    expect(runCli(["scan"])).toBe(2);
    expect(runCli(["scan", "fixtures/cursor/.cursor/mcp.json", "--fail-on", "bogus"])).toBe(2);
    expect(errs.length).toBeGreaterThan(0);
  });
});
