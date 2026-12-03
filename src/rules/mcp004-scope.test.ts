import { describe, expect, it } from "vitest";
import { parseConfig } from "../parsers.js";
import { mcp004Scope } from "./mcp004-scope.js";

function scanJson(config: unknown) {
  return mcp004Scope.run([parseConfig(JSON.stringify(config), "test-config.json")]);
}

describe("MCP004 excessive scope", () => {
  it("flags shell interpreters, root/home/drive filesystem roots, and broad access flags", () => {
    const findings = scanJson({
      mcpServers: {
        bashDirect: { command: "bash", args: ["-c", "echo hi"] },
        shellPkg: { command: "npx", args: ["-y", "mcp-shell-server@1.0.0"] },
        fsRoot: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/"] },
        fsHome: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "~"] },
        fsDrive: { command: "node", args: ["fs.js", "C:\\"] },
        broadFlag: { command: "node", args: ["srv.js", "--no-sandbox", "--allowed-dirs=*"] },
        dockerRoot: { command: "docker", args: ["run", "-v", "/:/host", "ghcr.io/org/fs:1.0.0"] },
      },
    });

    const servers = new Set(findings.map((f) => f.server));
    expect(servers).toEqual(
      new Set(["bashDirect", "shellPkg", "fsRoot", "fsHome", "fsDrive", "broadFlag", "dockerRoot"]),
    );
    expect(findings.find((f) => f.server === "fsRoot")?.severity).toBe("critical");
  });

  it("does not flag scoped project directories, safe Windows cmd wrappers, or read-only servers", () => {
    const findings = scanJson({
      mcpServers: {
        fsProject: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/Users/dev/projects/selene"],
        },
        winRunner: {
          command: "cmd",
          args: ["/c", "npx", "-y", "@modelcontextprotocol/server-memory@0.6.2"],
        },
        fetch: {
          command: "uvx",
          args: ["mcp-server-fetch==2025.1.17"],
        },
        docs: {
          url: "https://docs.example.com/mcp",
        },
      },
    });

    expect(findings).toEqual([]);
  });
});
