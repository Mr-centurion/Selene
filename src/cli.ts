#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { SEVERITIES, computeRiskScore, hasFailures, isSeverity, runRules, sortFindings } from "./engine.js";
import { formatServerTarget, toHtml } from "./html.js";
import { createLockfile, parseLockfile } from "./lockfile.js";
import { ConfigParseError, parseConfig } from "./parsers.js";
import { verifyAgainstLockfile } from "./rules/mcp002-rugpull.js";
import { redactArgsSecrets, redactUrlSecrets } from "./rules/mcp006-secrets.js";
import { toSarif } from "./sarif.js";
import type { Finding, ParsedConfig, ServerDef, Severity } from "./types.js";

const VERSION = "0.1.0";
const FORMATS = ["text", "json", "sarif", "html"] as const;
type OutputFormat = (typeof FORMATS)[number];

const HELP_TEXT = `Selene — local, deterministic MCP security scanner

Usage:
  selene scan <file...> [--format text|json|sarif|html] [--out <path>] [--json] [--fail-on <severity>]
  selene pin <config> [--out selene.lock.json]
  selene verify <config> [--lock selene.lock.json] [--format text|json|sarif|html] [--out <path>] [--json]
  selene --help | --version

Commands:
  scan <file...>       Parse MCP config(s) or tools/list JSON and run security rules
  pin <config>         Write a secret-free SHA-256 lockfile snapshot of servers/tools
  verify <config>      Compare config or tools/list against a pinned lockfile (MCP002)

Options:
  --format <format>    Output format: text, json, sarif, or html (default: text)
  --json               Shorthand for --format json
  --fail-on <level>    Minimum severity that causes exit code 1 (default: high)
                       Choices: ${SEVERITIES.join(", ")}
  --out <path>         Output path for \`pin\` (default: selene.lock.json) or \`--format html\`
  --lock <path>        Lockfile path for \`verify\` (default: selene.lock.json)
  -h, --help           Show help
  -v, --version        Show version
`;

function sanitizeServerForJson(server: ServerDef): Omit<ServerDef, "env" | "headers" | "raw"> {
  const safeUrl = server.url !== undefined ? redactUrlSecrets(server.url) : undefined;
  const safeArgs = server.args !== undefined ? redactArgsSecrets(server.args) : undefined;
  return {
    name: server.name,
    transport: server.transport,
    ...(server.command !== undefined ? { command: server.command } : {}),
    ...(safeArgs !== undefined ? { args: safeArgs } : {}),
    ...(safeUrl !== undefined ? { url: safeUrl } : {}),
    ...(server.disabled !== undefined ? { disabled: server.disabled } : {}),
  };
}

function emitHtmlReport(html: string, outPath: string | undefined): void {
  if (outPath !== undefined) {
    writeFileSync(outPath, html, "utf8");
    console.log(`Wrote HTML report to ${outPath}.`);
  } else {
    console.log(html.trimEnd());
  }
}

function formatFindingLocation(finding: Finding): string {
  const subject = finding.tool
    ? finding.server
      ? `${finding.server}/${finding.tool}`
      : finding.tool
    : finding.server;
  const field = finding.location?.field;
  const parts = [subject, field].filter(Boolean);
  return parts.length > 0 ? ` (${parts.join(" › ")})` : "";
}

function printParsedSummary(parsed: ParsedConfig): void {
  console.log(`Client: ${parsed.client}`);
  console.log(`Source: ${parsed.sourcePath}`);

  if (parsed.servers.length > 0) {
    console.log(`Servers (${parsed.servers.length}):`);
    for (const server of parsed.servers) {
      const target = formatServerTarget(server);
      const disabled = server.disabled ? " (disabled)" : "";
      console.log(`  - ${server.name} [${server.transport}] ${target}${disabled}`);
    }
    return;
  }

  if (parsed.tools.length > 0) {
    console.log(`Tools (${parsed.tools.length}):`);
    for (const tool of parsed.tools) {
      const desc = tool.description ? ` — ${tool.description}` : "";
      console.log(`  - ${tool.name}${desc}`);
    }
    return;
  }

  console.log("No servers or tools found.");
}

function printFindings(findings: readonly Finding[]): void {
  const risk = computeRiskScore(findings);
  console.log("");
  console.log(`Risk Score: ${risk.score}/100 (${risk.level.toUpperCase()})`);
  if (findings.length === 0) {
    console.log("No findings.");
    return;
  }

  console.log(`Findings (${findings.length}):`);
  for (const finding of findings) {
    const where = formatFindingLocation(finding);
    console.log(
      `  [${finding.severity.toUpperCase()}] ${finding.ruleId}${where}: ${finding.message}`,
    );
  }
}

export function runCli(argv: string[]): number {
  let parsedArgs: ReturnType<typeof parseArgs>;
  try {
    parsedArgs = parseArgs({
      args: argv,
      options: {
        format: { type: "string" },
        json: { type: "boolean", default: false },
        "fail-on": { type: "string", default: "high" },
        out: { type: "string" },
        lock: { type: "string", default: "selene.lock.json" },
        help: { type: "boolean", short: "h", default: false },
        version: { type: "boolean", short: "v", default: false },
      },
      allowPositionals: true,
      strict: true,
    });
  } catch (err) {
    console.error(`Error: ${(err as Error).message}`);
    console.error("Run `selene --help` for usage.");
    return 2;
  }

  const { values, positionals } = parsedArgs;

  if (values.help) {
    console.log(HELP_TEXT.trimEnd());
    return 0;
  }
  if (values.version) {
    console.log(VERSION);
    return 0;
  }

  const rawFormat = typeof values.format === "string" ? values.format.toLowerCase() : undefined;
  if (rawFormat !== undefined && !(FORMATS as readonly string[]).includes(rawFormat)) {
    console.error(
      `Error: invalid --format "${String(values.format)}". Expected one of: ${FORMATS.join(", ")}.`,
    );
    return 2;
  }
  if (values.json && rawFormat !== undefined && rawFormat !== "json") {
    console.error("Error: --json cannot be combined with a different --format.");
    return 2;
  }
  const format: OutputFormat = values.json ? "json" : ((rawFormat as OutputFormat | undefined) ?? "text");

  const failOnRaw = typeof values["fail-on"] === "string" ? values["fail-on"].toLowerCase() : "high";
  if (!isSeverity(failOnRaw)) {
    console.error(
      `Error: invalid --fail-on severity "${String(values["fail-on"])}". Expected one of: ${SEVERITIES.join(", ")}.`,
    );
    return 2;
  }
  const failOn: Severity = failOnRaw;

  const [command, ...files] = positionals;
  const outArg = typeof values.out === "string" ? values.out : undefined;
  if ((command === "scan" || command === "verify") && outArg !== undefined && format !== "html") {
    console.error("Error: --out on `scan` or `verify` requires `--format html`.");
    return 2;
  }

  if (command === "pin") {
    if (files.length !== 1) {
      console.error("Error: expected `selene pin <config> [--out selene.lock.json]`.");
      return 2;
    }
    const configPath = files[0]!;
    const outPath = typeof values.out === "string" ? values.out : "selene.lock.json";
    let content: string;
    try {
      content = readFileSync(configPath, "utf8");
    } catch (err) {
      console.error(`Error: could not read "${configPath}": ${(err as Error).message}`);
      return 2;
    }
    let parsed: ParsedConfig;
    try {
      parsed = parseConfig(content, configPath);
    } catch (err) {
      if (err instanceof ConfigParseError) {
        console.error(`Error: ${err.message}`);
        return 2;
      }
      throw err;
    }
    const lockfile = createLockfile(parsed);
    writeFileSync(outPath, `${JSON.stringify(lockfile, null, 2)}\n`, "utf8");
    console.log(
      `Pinned ${lockfile.servers.length} server(s) and ${lockfile.tools.length} tool(s) to ${outPath}.`,
    );
    return 0;
  }

  if (command === "verify") {
    if (files.length !== 1) {
      console.error("Error: expected `selene verify <config> [--lock selene.lock.json] [--json]`.");
      return 2;
    }
    const configPath = files[0]!;
    const lockPath = typeof values.lock === "string" ? values.lock : "selene.lock.json";
    let content: string;
    try {
      content = readFileSync(configPath, "utf8");
    } catch (err) {
      console.error(`Error: could not read "${configPath}": ${(err as Error).message}`);
      return 2;
    }
    let parsed: ParsedConfig;
    try {
      parsed = parseConfig(content, configPath);
    } catch (err) {
      if (err instanceof ConfigParseError) {
        console.error(`Error: ${err.message}`);
        return 2;
      }
      throw err;
    }
    let lockfile;
    try {
      lockfile = parseLockfile(JSON.parse(readFileSync(lockPath, "utf8")));
    } catch (err) {
      console.error(`Error: could not read lockfile "${lockPath}": ${(err as Error).message}`);
      return 2;
    }

    const findings = sortFindings(verifyAgainstLockfile(parsed, lockfile));
    const risk = computeRiskScore(findings);
    if (format === "html") {
      const html = toHtml({
        configs: [parsed],
        findings,
        version: VERSION,
        mode: "verify",
        lockfile: lockPath,
      });
      emitHtmlReport(html, outArg);
    } else if (format === "sarif") {
      console.log(JSON.stringify(toSarif(findings, { version: VERSION }), null, 2));
    } else if (format === "json") {
      console.log(
        JSON.stringify(
          {
            client: parsed.client,
            sourcePath: parsed.sourcePath,
            lockfile: lockPath,
            servers: parsed.servers.map(sanitizeServerForJson),
            tools: parsed.tools,
            riskScore: risk.score,
            riskLevel: risk.level,
            findings,
          },
          null,
          2,
        ),
      );
    } else {
      printParsedSummary(parsed);
      printFindings(findings);
    }
    return findings.length > 0 ? 1 : 0;
  }

  if (command !== "scan" || files.length === 0) {
    console.error("Error: expected `selene scan <file...> [--json] [--fail-on <severity>]`.");
    console.error("Run `selene --help` for usage.");
    return 2;
  }

  const configs: ParsedConfig[] = [];
  for (const filePath of files) {
    let content: string;
    try {
      content = readFileSync(filePath, "utf8");
    } catch (err) {
      console.error(`Error: could not read "${filePath}": ${(err as Error).message}`);
      return 2;
    }

    try {
      configs.push(parseConfig(content, filePath));
    } catch (err) {
      if (err instanceof ConfigParseError) {
        console.error(`Error: ${err.message}`);
        return 2;
      }
      throw err;
    }
  }

  const findings = runRules(configs);
  const risk = computeRiskScore(findings);

  if (format === "html") {
    const html = toHtml({
      configs,
      findings,
      version: VERSION,
      mode: "scan",
    });
    emitHtmlReport(html, outArg);
  } else if (format === "sarif") {
    console.log(JSON.stringify(toSarif(findings, { version: VERSION }), null, 2));
  } else if (format === "json") {
    const payload =
      configs.length === 1
        ? {
            client: configs[0]!.client,
            sourcePath: configs[0]!.sourcePath,
            servers: configs[0]!.servers.map(sanitizeServerForJson),
            tools: configs[0]!.tools,
            riskScore: risk.score,
            riskLevel: risk.level,
            findings,
          }
        : {
            configs: configs.map((c) => ({
              client: c.client,
              sourcePath: c.sourcePath,
              servers: c.servers.map(sanitizeServerForJson),
              tools: c.tools,
            })),
            riskScore: risk.score,
            riskLevel: risk.level,
            findings,
          };
    console.log(JSON.stringify(payload, null, 2));
  } else {
    for (let i = 0; i < configs.length; i++) {
      if (i > 0) console.log("");
      printParsedSummary(configs[i]!);
    }
    printFindings(findings);
  }

  return hasFailures(findings, failOn) ? 1 : 0;
}

const isDirectRun =
  typeof process !== "undefined" &&
  Array.isArray(process.argv) &&
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith("/cli.js") ||
    process.argv[1].endsWith("/cli.ts") ||
    process.argv[1].endsWith("/selene"));

if (isDirectRun) {
  process.exitCode = runCli(process.argv.slice(2));
}
