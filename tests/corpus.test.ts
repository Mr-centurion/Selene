import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runCli } from "../src/cli.js";
import { rules, runRules } from "../src/engine.js";
import { parseConfig } from "../src/parsers.js";
import type { ClientKind, Finding, Severity } from "../src/types.js";

interface ExpectedFinding {
  rule: string;
  severity: Severity;
  count: number;
}

interface ManifestEntry {
  id: string;
  file: string;
  client: ClientKind;
  expect: ExpectedFinding[];
}

const CORPUS_DIR = resolve(process.cwd(), "corpus");
const manifest = JSON.parse(
  readFileSync(resolve(CORPUS_DIR, "manifest.json"), "utf8"),
) as ManifestEntry[];

const IMPLEMENTED_RULES = new Set(rules.map((r) => r.id));

function summarize(findings: readonly Finding[]): ExpectedFinding[] {
  const counts = new Map<string, ExpectedFinding>();
  for (const f of findings) {
    const key = `${f.ruleId}:${f.severity}`;
    const prev = counts.get(key);
    if (prev) {
      prev.count++;
    } else {
      counts.set(key, { rule: f.ruleId, severity: f.severity, count: 1 });
    }
  }
  return [...counts.values()].sort(
    (a, b) => a.rule.localeCompare(b.rule) || a.severity.localeCompare(b.severity),
  );
}

function normalizeExpect(items: readonly ExpectedFinding[]): ExpectedFinding[] {
  return [...items].sort(
    (a, b) => a.rule.localeCompare(b.rule) || a.severity.localeCompare(b.severity),
  );
}

function formatMismatchDiff(
  entry: ManifestEntry,
  expected: ExpectedFinding[],
  actual: ExpectedFinding[],
  findings: readonly Finding[],
): string {
  return [
    `Corpus mismatch for "${entry.id}" (${entry.file})`,
    `Expected: ${JSON.stringify(expected)}`,
    `Actual:   ${JSON.stringify(actual)}`,
    `Details:  ${JSON.stringify(findings.map((f) => ({ ruleId: f.ruleId, severity: f.severity, message: f.message })))}`,
  ].join("\n");
}

function extractRawSecrets(configJson: unknown): string[] {
  const secrets: string[] = [];
  if (typeof configJson !== "object" || configJson === null) return secrets;
  const servers = (configJson as { mcpServers?: Record<string, Record<string, unknown>> }).mcpServers;
  if (!servers) return secrets;

  for (const entry of Object.values(servers)) {
    if (typeof entry.env === "object" && entry.env !== null) {
      for (const val of Object.values(entry.env as Record<string, unknown>)) {
        if (typeof val === "string" && val.length >= 8) secrets.push(val);
      }
    }
    if (typeof entry.headers === "object" && entry.headers !== null) {
      for (const val of Object.values(entry.headers as Record<string, unknown>)) {
        if (typeof val === "string") {
          const token = val.replace(/^Bearer\s+/i, "").trim();
          if (token.length >= 8) secrets.push(token);
        }
      }
    }
    if (Array.isArray(entry.args)) {
      for (const arg of entry.args) {
        if (typeof arg !== "string") continue;
        const bearer = arg.match(/Bearer\s+([^\s"']+)/i);
        if (bearer?.[1]) secrets.push(bearer[1]);
        if (/^(?:AKIA|ghp_|sk-)/.test(arg)) secrets.push(arg);
      }
    }
    if (typeof entry.url === "string") {
      try {
        const parsed = new URL(entry.url);
        if (parsed.password) secrets.push(decodeURIComponent(parsed.password));
      } catch {
        // ignore invalid URLs
      }
    }
  }
  return secrets;
}

describe("corpus manifest", () => {
  for (const entry of manifest) {
    const expectedImplemented = entry.expect.filter((e) => IMPLEMENTED_RULES.has(e.rule));
    const onlyUnimplementedRules = entry.expect.length > 0 && expectedImplemented.length === 0;

    it.skipIf(onlyUnimplementedRules)(
      `${entry.id} (${entry.file})`,
      () => {
        const fullPath = resolve(CORPUS_DIR, entry.file);
        const text = readFileSync(fullPath, "utf8");
        const parsed = parseConfig(text, fullPath);

        expect(parsed.client).toBe(entry.client);

        const findings = runRules([parsed]);
        const actual = summarize(findings);
        const expected = normalizeExpect(expectedImplemented);

        expect(actual, formatMismatchDiff(entry, expected, actual, findings)).toEqual(expected);
      },
    );
  }
});

describe("secret redaction in CLI text and JSON output", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const secretCases = manifest.filter((entry) => entry.id.startsWith("secret-"));

  it("covers all secret-* corpus cases", () => {
    expect(secretCases.length).toBeGreaterThanOrEqual(6);
  });

  for (const entry of secretCases) {
    it(`never leaks raw secret values for ${entry.id} in text or --json output`, () => {
      const fullPath = resolve(CORPUS_DIR, entry.file);
      const rawJson = JSON.parse(readFileSync(fullPath, "utf8")) as unknown;
      const rawSecrets = extractRawSecrets(rawJson);
      expect(rawSecrets.length).toBeGreaterThan(0);

      for (const flagSet of [[], ["--json"]] as const) {
        const stdout: string[] = [];
        const stderr: string[] = [];
        vi.spyOn(console, "log").mockImplementation((m?: unknown) => {
          stdout.push(String(m ?? ""));
        });
        vi.spyOn(console, "error").mockImplementation((m?: unknown) => {
          stderr.push(String(m ?? ""));
        });

        const exitCode = runCli(["scan", fullPath, ...flagSet]);
        expect(exitCode).toBe(1);

        const combined = [...stdout, ...stderr].join("\n");
        for (const secret of rawSecrets) {
          expect(combined).not.toContain(secret);
          // Also ensure no 10-character partial slice of the secret appears in output.
          if (secret.length >= 10) {
            expect(combined).not.toContain(secret.slice(0, 10));
            expect(combined).not.toContain(secret.slice(-10));
          }
        }
        vi.restoreAllMocks();
      }
    });
  }
});
