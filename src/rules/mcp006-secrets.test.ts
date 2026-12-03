import { describe, expect, it } from "vitest";
import { parseConfig } from "../parsers.js";
import { mcp006Secrets } from "./mcp006-secrets.js";

function scanJson(config: unknown) {
  return mcp006Secrets.run([parseConfig(JSON.stringify(config), "test-config.json")]);
}

describe("MCP006 plaintext secrets", () => {
  it("flags known token formats in env, headers, args, and URL userinfo without printing the secret", () => {
    const ghToken = `ghp_${"A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"}`;
    const ghPat = `github_pat_${"11ABCDEFG_0123456789abcdef0123456789"}`;
    const openaiKey = `sk-proj-${"AbCdEfGhIjKlMnOpQrStUvWxYz012345"}`;
    const awsKey = `AKIA${"IOSFODNN7EXAMPLE"}`;
    const slackToken = `xoxb-${"123456789012-1234567890123-abcdefghijklmnop"}`;
    const pemKey = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----";
    const urlPass = "s3cr3tDbPass!";

    const findings = scanJson({
      mcpServers: {
        s1: {
          command: "node",
          args: ["server.js", "--token", ghPat, `postgresql://admin:${urlPass}@db.internal:5432/app`],
          env: {
            GITHUB_TOKEN: ghToken,
            OPENAI_API_KEY: openaiKey,
            AWS_ACCESS_KEY_ID: awsKey,
            SIGNING_KEY: pemKey,
          },
        },
        s2: {
          url: `https://x:${urlPass}@mcp.example.com/sse`,
          headers: {
            Authorization: `Bearer ${slackToken}`,
          },
        },
      },
    });

    expect(findings.length).toBeGreaterThanOrEqual(8);
    expect(findings.every((f) => f.ruleId === "MCP006")).toBe(true);

    const serialized = JSON.stringify(findings);
    for (const secret of [ghToken, ghPat, openaiKey, awsKey, slackToken, "MIIEowIBAAKCAQEA", urlPass]) {
      expect(serialized).not.toContain(secret);
    }
  });

  it("flags high-entropy values under secret-named keys", () => {
    const customSecret = "aB3$kL9#mN2@pQ5!zX8w";
    const findings = scanJson({
      mcpServers: {
        api: {
          url: "https://mcp.example.com/mcp",
          headers: {
            "X-Api-Key": customSecret,
          },
          env: {
            DB_PASSWORD: customSecret,
          },
        },
      },
    });

    expect(findings).toHaveLength(2);
    expect(findings.map((f) => f.location?.field)).toEqual(["env.DB_PASSWORD", "headers.X-Api-Key"]);
    expect(JSON.stringify(findings)).not.toContain(customSecret);
  });

  it("ignores variable references, placeholders, and non-secret metadata keys", () => {
    const findings = scanJson({
      mcpServers: {
        clean: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-postgres@0.6.2", "postgresql://localhost:5432/app"],
          env: {
            GITHUB_TOKEN: "${GITHUB_TOKEN}",
            OPENAI_API_KEY: "${input:openai_key}",
            SLACK_TOKEN: "$SLACK_TOKEN",
            DB_PASSWORD: "%DB_PASSWORD%",
            API_KEY: "your-api-key-here",
            MEMORY_FILE_PATH: "/Users/dev/.mcp/memory-9f8e7d6c5b4a.json",
            TOKEN_ENDPOINT: "https://auth.example.com/oauth/token",
          },
        },
        remote: {
          url: "https://mcp.example.com/mcp",
          headers: {
            Authorization: "Bearer ${AUTH_TOKEN}",
            "X-Client-Name": "selene-scanner-v1",
          },
        },
      },
    });

    expect(findings).toEqual([]);
  });
});
