import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { ConfigParseError, detectClientByPath, parseConfig, stripJsonc } from "./parsers.js";

function readFixture(name: string): { path: string; text: string } {
  const path = resolve(process.cwd(), "fixtures", name);
  return { path, text: readFileSync(path, "utf8") };
}

describe("parseConfig — client fixtures", () => {
  it("parses Claude Desktop config", () => {
    const { path, text } = readFixture("claude-desktop/claude_desktop_config.json");
    const parsed = parseConfig(text, path);

    expect(parsed.client).toBe("claude-desktop");
    expect(parsed.servers.map((s) => s.name)).toEqual(["filesystem", "memory"]);
    expect(parsed.servers[0]).toMatchObject({
      name: "filesystem",
      transport: "stdio",
      command: "npx",
      args: ["-y", "@modelcontextprotocol/server-filesystem", "/Users/dev/projects"],
    });
    expect(parsed.servers[1]?.env).toEqual({
      MEMORY_FILE_PATH: "/Users/dev/.mcp/memory.json",
    });
  });

  it("parses Claude Code config", () => {
    const { path, text } = readFixture("claude-code/.mcp.json");
    const parsed = parseConfig(text, path);

    expect(parsed.client).toBe("claude-code");
    expect(parsed.servers.map((s) => s.name)).toEqual(["github", "postgres"]);
    expect(parsed.servers[0]).toMatchObject({
      name: "github",
      transport: "http",
      url: "https://api.githubcopilot.com/mcp/",
      headers: { Authorization: "Bearer ${GITHUB_TOKEN}" },
    });
    expect(parsed.servers[1]?.transport).toBe("stdio");
  });

  it("parses Cursor config", () => {
    const { path, text } = readFixture("cursor/.cursor/mcp.json");
    const parsed = parseConfig(text, path);

    expect(parsed.client).toBe("cursor");
    expect(parsed.servers.map((s) => s.name)).toEqual(["linear", "playwright"]);
    expect(parsed.servers[0]).toMatchObject({
      name: "linear",
      transport: "sse",
      url: "https://mcp.linear.app/sse",
    });
    expect(parsed.servers[1]?.command).toBe("npx");
  });

  it("parses VS Code JSONC config with servers key", () => {
    const { path, text } = readFixture("vscode/.vscode/mcp.json");
    const parsed = parseConfig(text, path);

    expect(parsed.client).toBe("vscode");
    expect(parsed.servers.map((s) => s.name)).toEqual(["fetch", "docs"]);
    expect(parsed.servers[0]).toMatchObject({
      name: "fetch",
      transport: "stdio",
      command: "uvx",
      args: ["mcp-server-fetch"],
    });
    expect(parsed.servers[1]).toMatchObject({
      name: "docs",
      transport: "http",
      url: "https://docs.example.com/mcp",
      headers: { "X-Client": "vscode" },
    });
  });

  it("parses Windsurf config with serverUrl", () => {
    const { path, text } = readFixture("windsurf/.codeium/windsurf/mcp_config.json");
    const parsed = parseConfig(text, path);

    expect(parsed.client).toBe("windsurf");
    expect(parsed.servers.map((s) => s.name)).toEqual(["context7", "git"]);
    expect(parsed.servers[0]).toMatchObject({
      name: "context7",
      transport: "http",
      url: "https://mcp.context7.com/mcp",
      headers: { CONTEXT7_API_KEY: "${CONTEXT7_API_KEY}" },
    });
    expect(parsed.servers[1]?.command).toBe("uvx");
  });

  it("parses raw tools/list fixture", () => {
    const { path, text } = readFixture("tools-list.json");
    const parsed = parseConfig(text, path);

    expect(parsed.client).toBe("tools-list");
    expect(parsed.servers).toEqual([]);
    expect(parsed.tools.map((t) => t.name)).toEqual(["get_weather", "get_forecast"]);
    expect(parsed.tools[0]?.title).toBe("Get Weather");
  });
});

describe("parseConfig — client detection by path and shape", () => {
  it("detects standard OS config paths", () => {
    const mcpServersJson = JSON.stringify({ mcpServers: { s: { command: "node" } } });
    expect(
      parseConfig(mcpServersJson, "/Users/alice/Library/Application Support/Claude/claude_desktop_config.json").client,
    ).toBe("claude-desktop");
    expect(parseConfig(mcpServersJson, "/repo/.mcp.json").client).toBe("claude-code");
    expect(parseConfig(mcpServersJson, "/home/alice/.cursor/mcp.json").client).toBe("cursor");
    expect(parseConfig(mcpServersJson, "/home/alice/.codeium/windsurf/mcp_config.json").client).toBe("windsurf");
  });

  it("detects VS Code by shape regardless of path", () => {
    const serversShape = JSON.stringify({ servers: { fetch: { command: "uvx" } } });
    const settingsShape = JSON.stringify({ mcp: { servers: { fetch: { command: "uvx" } } } });
    expect(parseConfig(serversShape, "arbitrary.json").client).toBe("vscode");
    expect(parseConfig(settingsShape, "settings.json").client).toBe("vscode");
  });

  it("detects Windsurf by serverUrl shape regardless of path", () => {
    const json = JSON.stringify({
      mcpServers: { remote: { serverUrl: "https://mcp.example.com/sse" } },
    });
    expect(parseConfig(json, "generic-config.json").client).toBe("windsurf");
  });

  it("accepts {tools:[]}, {result:{tools:[]}}, and bare arrays", () => {
    const tool = { name: "ping", description: "Check health" };
    expect(parseConfig(JSON.stringify({ tools: [tool] }), "a.json").tools).toHaveLength(1);
    expect(parseConfig(JSON.stringify({ result: { tools: [tool] } }), "b.json").tools).toHaveLength(1);
    expect(parseConfig(JSON.stringify([tool]), "c.json").tools).toHaveLength(1);
  });

  it("prioritizes exact filenames and exact directory segments over folder substrings", () => {
    const mcpServersJson = JSON.stringify({ mcpServers: { s: { command: "node" } } });
    const vscodeJson = JSON.stringify({ servers: { s: { command: "node" } } });

    expect(parseConfig(mcpServersJson, "~/cursor-demo/.mcp.json").client).toBe("claude-code");
    expect(parseConfig(vscodeJson, "~/windsurf-notes/.vscode/mcp.json").client).toBe("vscode");
    expect(detectClientByPath("~/windsurf-notes/.vscode/mcp.json")).toBe("vscode");
    expect(parseConfig(mcpServersJson, "~/windsurf-notes/.cursor/mcp.json").client).toBe("cursor");
    expect(parseConfig(mcpServersJson, "~/projects/windsurf/.cursor/mcp.json").client).toBe("cursor");
    expect(detectClientByPath("~/Library/Application Support/Claude/other.json")).toBeUndefined();
    expect(
      detectClientByPath("~/Library/Application Support/Claude/claude_desktop_config.json"),
    ).toBe("claude-desktop");
    expect(detectClientByPath("~/tmp/cursor.json")).toBeUndefined();
    expect(detectClientByPath("~/tmp/claude-code.json")).toBeUndefined();
  });

  it("handles Windows backslash paths cleanly", () => {
    const mcpServersJson = JSON.stringify({ mcpServers: { s: { command: "node" } } });
    const vscodeJson = JSON.stringify({ servers: { s: { command: "node" } } });

    expect(parseConfig(mcpServersJson, String.raw`C:\Users\alice\.cursor\mcp.json`).client).toBe(
      "cursor",
    );
    expect(parseConfig(mcpServersJson, String.raw`C:\Users\alice\cursor-demo\.mcp.json`).client).toBe(
      "claude-code",
    );
    expect(
      parseConfig(vscodeJson, String.raw`C:\Users\alice\windsurf-notes\.vscode\mcp.json`).client,
    ).toBe("vscode");
    expect(
      parseConfig(
        mcpServersJson,
        String.raw`C:\Users\alice\AppData\Roaming\Claude\claude_desktop_config.json`,
      ).client,
    ).toBe("claude-desktop");
    expect(
      parseConfig(mcpServersJson, String.raw`C:\Users\alice\.codeium\windsurf\mcp_config.json`)
        .client,
    ).toBe("windsurf");
  });
});

describe("stripJsonc & error handling", () => {
  it("strips comments and trailing commas without breaking // or ,} inside strings", () => {
    const jsonc = `{
      // line comment
      "mcpServers": {
        "web": {
          "url": "https://example.com/path?next=//keep/*also*/,}",
          "args": [
            "//unc/share", // inline comment
            "escaped\\"quote//still-string",
          ], /* block
          comment */
        },
      },
    }`;

    const parsed = parseConfig(jsonc, "test.jsonc");
    expect(parsed.servers[0]?.url).toBe("https://example.com/path?next=//keep/*also*/,}");
    expect(parsed.servers[0]?.args).toEqual(["//unc/share", 'escaped"quote//still-string']);
    expect(() => JSON.parse(stripJsonc(jsonc))).not.toThrow();
  });

  it("throws ConfigParseError with clear message on invalid JSON", () => {
    expect(() => parseConfig('{ "mcpServers": { bad } }', "broken.json")).toThrowError(
      ConfigParseError,
    );
    expect(() => parseConfig("", "empty.json")).toThrowError(/empty/i);
    expect(() => parseConfig('{ /* unclosed', "unclosed.jsonc")).toThrowError(
      /Unterminated block comment/,
    );
    expect(() => parseConfig("{}", "unknown.json")).toThrowError(/Unrecognized MCP config/);
  });
});
