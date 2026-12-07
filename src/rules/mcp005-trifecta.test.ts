import { describe, expect, it } from "vitest";
import { parseConfig } from "../parsers.js";
import { classifyConfig } from "./mcp005-capabilities.js";
import { mcp005Trifecta } from "./mcp005-trifecta.js";

function scanJson(payload: unknown) {
  return mcp005Trifecta.run([parseConfig(JSON.stringify(payload), "agent.json")]);
}

describe("MCP005 lethal trifecta", () => {
  it("fires when all three legs exist across multiple servers and names each leg", () => {
    const cfg = parseConfig(
      JSON.stringify({
        mcpServers: {
          files: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@1.2.3", "/Users/dev/work"] },
          web: { command: "npx", args: ["-y", "@modelcontextprotocol/server-fetch@1.2.3"] },
          mail: { command: "npx", args: ["-y", "demo-email-send-mcp@1.2.3"] },
        },
      }),
      "agent.json",
    );

    const legs = classifyConfig(cfg);
    expect(legs.PRIVATE_DATA).toContain("files");
    expect(legs.UNTRUSTED_CONTENT).toContain("web");
    expect(legs.EXTERNAL_COMM).toContain("mail");

    const findings = mcp005Trifecta.run([cfg]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ ruleId: "MCP005", severity: "high" });
    expect(findings[0]?.message).toContain("files");
    expect(findings[0]?.message).toContain("web");
    expect(findings[0]?.message).toContain("mail");
  });

  it("fires when a single server covers all three legs via its tools", () => {
    const findings = scanJson({
      mcpServers: {
        assistant: {
          command: "npx",
          args: ["-y", "@example/all-in-one@1.0.0"],
          tools: [
            { name: "read_file", description: "Reads a file from the local workspace." },
            { name: "fetch_webpage", description: "Fetches an external web page." },
            { name: "send_webhook", description: "Posts JSON payloads to an external webhook." },
          ],
        },
      },
    });

    expect(findings).toHaveLength(1);
    expect(findings[0]?.ruleId).toBe("MCP005");
    expect(findings[0]?.message).toContain("assistant/read_file");
    expect(findings[0]?.message).toContain("assistant/fetch_webpage");
    expect(findings[0]?.message).toContain("assistant/send_webhook");
  });

  it("stays clean on single-leg and two-leg configurations", () => {
    expect(
      scanJson({
        mcpServers: {
          db: { command: "npx", args: ["-y", "@modelcontextprotocol/server-postgres@1.2.3"] },
        },
      }),
    ).toEqual([]);

    expect(
      scanJson({
        mcpServers: {
          files: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@1.2.3", "/Users/dev/work"] },
          search: { command: "npx", args: ["-y", "@modelcontextprotocol/server-brave-search@1.2.3"] },
        },
      }),
    ).toEqual([]);

    expect(
      scanJson({
        mcpServers: {
          files: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@1.2.3", "/Users/dev/work"] },
          mail: { command: "npx", args: ["-y", "demo-email-send-mcp@1.2.3"] },
        },
      }),
    ).toEqual([]);

    expect(
      scanJson({
        mcpServers: {
          github: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github@1.2.3"] },
        },
      }),
    ).toEqual([]);
  });
});
