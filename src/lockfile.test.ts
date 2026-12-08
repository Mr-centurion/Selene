import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runCli } from "./cli.js";
import { canonicalJson, createLockfile, parseLockfile } from "./lockfile.js";
import { parseConfig } from "./parsers.js";

describe("lockfile & selene pin", () => {
  const temps: string[] = [];

  afterEach(() => {
    vi.restoreAllMocks();
    for (const dir of temps.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("produces identical hashes regardless of JSON property order", () => {
    const a = canonicalJson({ b: 2, a: 1, nested: { z: true, y: false } });
    const b = canonicalJson({ nested: { y: false, z: true }, a: 1, b: 2 });
    expect(a).toBe(b);

    const cfg1 = parseConfig(
      JSON.stringify({
        tools: [
          {
            name: "read_file",
            description: "Read file",
            inputSchema: { type: "object", properties: { path: { type: "string" } } },
          },
        ],
      }),
      "a.json",
    );
    const cfg2 = parseConfig(
      JSON.stringify({
        tools: [
          {
            inputSchema: { properties: { path: { type: "string" } }, type: "object" },
            description: "Read file",
            name: "read_file",
          },
        ],
      }),
      "b.json",
    );

    expect(createLockfile(cfg1).tools).toEqual(createLockfile(cfg2).tools);
  });

  it("never stores env values, header values, or URL userinfo in the lockfile", () => {
    const fakeGh = `ghp_${"FAKE1234567890abcdef1234567890"}`;
    const fakeHeader = "FAKE_HeaderToken9876543210";
    const fakeUrlPass = "FAKE_UrlPass9876543210";
    const fakeArgSecret = "FAKE_ArgSecret9876543210";

    const cfg = parseConfig(
      JSON.stringify({
        mcpServers: {
          api: {
            command: "npx",
            args: ["-y", "@example/api@1.0.0", "--api-key", fakeArgSecret],
            env: {
              GITHUB_TOKEN: fakeGh,
              PLAIN_MODE: "production",
            },
          },
          remote: {
            url: `https://alice:${fakeUrlPass}@mcp.example.com/sse`,
            headers: {
              Authorization: `Bearer ${fakeHeader}`,
              "X-Tenant": "acme",
            },
          },
        },
      }),
      "secrets.json",
    );

    const lock = createLockfile(cfg);
    const serialized = JSON.stringify(lock, null, 2);

    expect(serialized).not.toContain(fakeGh);
    expect(serialized).not.toContain("production");
    expect(serialized).not.toContain(fakeHeader);
    expect(serialized).not.toContain("acme");
    expect(serialized).not.toContain(fakeUrlPass);
    expect(serialized).not.toContain("alice:");
    expect(serialized).not.toContain(fakeArgSecret);

    const apiPinned = lock.servers.find((s) => s.name === "api");
    expect(apiPinned?.envKeys).toEqual(["GITHUB_TOKEN", "PLAIN_MODE"]);
    expect(apiPinned?.hash).toMatch(/^sha256:[0-9a-f]{64}$/);

    const remotePinned = lock.servers.find((s) => s.name === "remote");
    expect(remotePinned?.headerKeys).toEqual(["Authorization", "X-Tenant"]);
    expect(remotePinned?.url).toBe("https://mcp.example.com/sse");
    expect(() => parseLockfile(JSON.parse(serialized))).not.toThrow();
  });

  it("writes a valid lockfile via `selene pin <config> --out <path>`", () => {
    const dir = mkdtempSync(join(tmpdir(), "selene-pin-"));
    temps.push(dir);
    const lockPath = join(dir, "selene.lock.json");

    const logs: string[] = [];
    vi.spyOn(console, "log").mockImplementation((m?: unknown) => logs.push(String(m ?? "")));

    const code = runCli([
      "pin",
      "corpus-starter/benign/configs/playwright-pinned/.mcp.json",
      "--out",
      lockPath,
    ]);
    expect(code).toBe(0);

    const parsedLock = parseLockfile(JSON.parse(readFileSync(lockPath, "utf8")));
    expect(parsedLock.version).toBe(1);
    expect(parsedLock.servers).toHaveLength(1);
    expect(parsedLock.servers[0]?.name).toBe("browser");
  });

  it("ignores rotating a secret in args because server hash uses redacted canonical form, while flagging command changes", () => {
    const dir = mkdtempSync(join(tmpdir(), "selene-rotate-"));
    temps.push(dir);
    const cfgPath = join(dir, ".mcp.json");
    const lockPath = join(dir, "selene.lock.json");

    const makeCfg = (command: string, token: string) =>
      JSON.stringify({
        mcpServers: {
          proxy: {
            command,
            args: ["dist/proxy.js", "-H", `Authorization: Bearer ${token}`],
          },
        },
      });

    writeFileSync(cfgPath, makeCfg("node", "FAKE_secret_alpha_1234567890"));
    vi.spyOn(console, "log").mockImplementation(() => {});
    expect(runCli(["pin", cfgPath, "--out", lockPath])).toBe(0);

    // Rotate the secret in args: redacted canonical hash stays identical -> clean verify (exit 0)
    writeFileSync(cfgPath, makeCfg("node", "FAKE_secret_omega_0987654321"));
    expect(runCli(["verify", cfgPath, "--lock", lockPath])).toBe(0);

    // Change the command: hash drifts -> MCP002 (exit 1)
    writeFileSync(cfgPath, makeCfg("bun", "FAKE_secret_omega_0987654321"));
    expect(runCli(["verify", cfgPath, "--lock", lockPath])).toBe(1);
  });
});
