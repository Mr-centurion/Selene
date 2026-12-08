import { describe, expect, it } from "vitest";
import advisoriesData from "../../data/advisories.json" with { type: "json" };
import { runRules } from "../engine.js";
import { parseConfig } from "../parsers.js";
import {
  compareSemver,
  detectTyposquat,
  editDistance,
  mcp007Advisories,
} from "./mcp007-advisories.js";

function scanJson(payload: unknown) {
  return mcp007Advisories.run([parseConfig(JSON.stringify(payload), "test.json")]);
}

describe("MCP007 known-bad packages, advisories & typosquatting", () => {
  it("flags malicious packages and vulnerable version ranges from bundled advisories", () => {
    const findings = scanJson({
      mcpServers: {
        mailAffected: { command: "npx", args: ["-y", "postmark-mcp@1.0.16"] },
        mailEarlier: { command: "npx", args: ["-y", "postmark-mcp@1.0.0"] },
        mailUnpinned: { command: "npx", args: ["-y", "postmark-mcp"] },
        remoteVuln: { command: "npx", args: ["-y", "mcp-remote@0.1.10", "https://mcp.example.com"] },
      },
    });

    expect(findings).toHaveLength(4);
    expect(findings.find((f) => f.server === "mailAffected")?.severity).toBe("critical");
    expect(findings.find((f) => f.server === "mailAffected")?.message).toContain("ADV-MCP-001");
    expect(findings.find((f) => f.server === "mailEarlier")?.severity).toBe("critical");
    expect(findings.find((f) => f.server === "mailUnpinned")?.severity).toBe("critical");
    expect(findings.find((f) => f.server === "remoteVuln")?.severity).toBe("high");
    expect(findings.find((f) => f.server === "remoteVuln")?.message).toContain("CVE-2025-6514");
  });

  it("includes metadata, note, lastUpdated, and source URL on every advisory", () => {
    expect(advisoriesData.lastUpdated).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(advisoriesData.note.toLowerCase()).toContain("not a vulnerability database");
    expect(advisoriesData.officialPackages).toHaveLength(13);
    for (const adv of advisoriesData.advisories) {
      expect(adv.source).toMatch(/^https:\/\//);
    }
  });

  it("does not flag fixed versions outside advisory affected range", () => {
    const findings = scanJson({
      mcpServers: {
        remoteFixed: { command: "npx", args: ["-y", "mcp-remote@0.1.16", "https://mcp.example.com"] },
        remotePre: { command: "npx", args: ["-y", "mcp-remote@0.0.4", "https://mcp.example.com"] },
      },
    });

    expect(findings).toEqual([]);
  });

  it("flags typosquats against official @modelcontextprotocol packages", () => {
    const findings = scanJson({
      mcpServers: {
        typoName: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-filesysten@1.0.0", "/tmp/work"],
        },
        typoScope: {
          command: "npx",
          args: ["-y", "@modelcontextprotocl/server-github@1.0.0"],
        },
        unscopedTypo: {
          command: "npx",
          args: ["-y", "server-filesysten@1.0.0", "/tmp/work"],
        },
        hijackedScope: {
          command: "npx",
          args: ["-y", "@rogue-scope/server-filesystem@1.0.0", "/tmp/work"],
        },
      },
    });

    expect(findings).toHaveLength(4);
    expect(findings.every((f) => f.ruleId === "MCP007" && f.message.includes("typosquat"))).toBe(true);
  });

  it("produces zero findings across all 13 official packages and flags none as typosquats", () => {
    const servers: Record<string, { command: string; args: string[] }> = {};
    for (const pkg of advisoriesData.officialPackages) {
      expect(detectTyposquat(pkg)).toBeUndefined();
      const shortName = pkg.replace("@modelcontextprotocol/", "");
      servers[shortName] = { command: "npx", args: ["-y", `${pkg}@1.0.0`] };
    }

    const findings = scanJson({ mcpServers: servers });
    expect(findings).toEqual([]);
  });

  it("keeps legitimate pinned third-party packages clean", () => {
    const cfg = parseConfig(
      JSON.stringify({
        mcpServers: {
          playwright: { command: "npx", args: ["-y", "@playwright/mcp@0.0.20"] },
          context7: { command: "npx", args: ["-y", "@upstash/context7-mcp@1.0.6"] },
          fetchPy: { command: "uvx", args: ["mcp-server-fetch==2025.1.17"] },
        },
      }),
      "test.json",
    );

    expect(mcp007Advisories.run([cfg])).toEqual([]);
    expect(runRules([cfg])).toEqual([]);
  });

  it("computes semver comparisons and Levenshtein edit distances accurately", () => {
    expect(compareSemver("0.1.15", "0.1.16")).toBe(-1);
    expect(compareSemver("0.1.16", "0.1.16")).toBe(0);
    expect(compareSemver("0.2.0", "0.1.16")).toBe(1);
    expect(editDistance("server-filesystem", "server-filesysten")).toBe(1);
  });
});
