#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { ConfigParseError, parseConfig } from "./parsers.js";
import type { ParsedConfig, ServerDef } from "./types.js";

const VERSION = "0.1.0";

const HELP_TEXT = `Selene — local, deterministic MCP security scanner

Usage:
  selene scan <file> [--json]
  selene --help | --version

Commands:
  scan <file>    Parse an MCP config or tools/list JSON and list servers

Options:
  --json         Output parsed result as JSON
  -h, --help     Show help
  -v, --version  Show version
`;

function formatServerTarget(server: ServerDef): string {
  if (server.command !== undefined) {
    return [server.command, ...(server.args ?? [])].join(" ");
  }
  if (server.url !== undefined) {
    return server.url;
  }
  return "(no command or url)";
}

function printTextSummary(parsed: ParsedConfig): void {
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

export function runCli(argv: string[]): number {
  let parsedArgs: ReturnType<typeof parseArgs>;
  try {
    parsedArgs = parseArgs({
      args: argv,
      options: {
        json: { type: "boolean", default: false },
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

  const [command, filePath, ...extra] = positionals;
  if (command !== "scan" || !filePath || extra.length > 0) {
    console.error("Error: expected `selene scan <file> [--json]`.");
    console.error("Run `selene --help` for usage.");
    return 2;
  }

  let content: string;
  try {
    content = readFileSync(filePath, "utf8");
  } catch (err) {
    console.error(`Error: could not read "${filePath}": ${(err as Error).message}`);
    return 2;
  }

  let parsed: ParsedConfig;
  try {
    parsed = parseConfig(content, filePath);
  } catch (err) {
    if (err instanceof ConfigParseError) {
      console.error(`Error: ${err.message}`);
      return 2;
    }
    throw err;
  }

  if (values.json) {
    console.log(
      JSON.stringify(
        {
          client: parsed.client,
          sourcePath: parsed.sourcePath,
          servers: parsed.servers,
          tools: parsed.tools,
        },
        null,
        2,
      ),
    );
  } else {
    printTextSummary(parsed);
  }

  return 0;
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
