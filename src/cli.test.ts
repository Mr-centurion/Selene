import { afterEach, describe, expect, it, vi } from "vitest";
import { runCli } from "./cli.js";

describe("CLI scan command", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("lists servers in text mode for a client fixture", () => {
    const logs: string[] = [];
    vi.spyOn(console, "log").mockImplementation((msg?: unknown) => {
      logs.push(String(msg ?? ""));
    });

    const code = runCli(["scan", "fixtures/claude-desktop/claude_desktop_config.json"]);
    const out = logs.join("\n");

    expect(code).toBe(0);
    expect(out).toContain("Client: claude-desktop");
    expect(out).toContain("filesystem [stdio]");
    expect(out).toContain("memory [stdio]");
  });

  it("outputs valid JSON with --json", () => {
    const logs: string[] = [];
    vi.spyOn(console, "log").mockImplementation((msg?: unknown) => {
      logs.push(String(msg ?? ""));
    });

    const code = runCli(["scan", "fixtures/vscode/.vscode/mcp.json", "--json"]);
    expect(code).toBe(0);

    const parsed = JSON.parse(logs.join("\n")) as {
      client: string;
      servers: { name: string }[];
    };
    expect(parsed.client).toBe("vscode");
    expect(parsed.servers.map((s) => s.name)).toEqual(["fetch", "docs"]);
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

  it("returns exit code 2 on missing file or bad usage", () => {
    const errs: string[] = [];
    vi.spyOn(console, "error").mockImplementation((msg?: unknown) => {
      errs.push(String(msg ?? ""));
    });

    expect(runCli(["scan", "fixtures/does-not-exist.json"])).toBe(2);
    expect(runCli(["scan"])).toBe(2);
    expect(errs.length).toBeGreaterThan(0);
  });
});
