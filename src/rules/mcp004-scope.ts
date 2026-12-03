import type { Finding, ParsedConfig, Rule, ServerDef, Severity, ToolDef } from "../types.js";

const SHELL_COMMANDS = new Set([
  "sh",
  "bash",
  "zsh",
  "fish",
  "dash",
  "ksh",
  "ash",
  "cmd",
  "powershell",
  "pwsh",
]);

const SAFE_WINDOWS_WRAPPED_RUNNERS = new Set([
  "npx",
  "bunx",
  "uvx",
  "pipx",
  "node",
  "python",
  "python3",
  "docker",
  "podman",
]);

const SHELL_PACKAGE_OR_SCRIPT =
  /(?:^|[-_/])(?:mcp[-_]?shell|shell[-_]?mcp|server[-_]?shell|server[-_]?commands|mcp[-_]?exec|exec[-_]?mcp|desktop[-_]?commander|iterm[-_]?mcp|terminal[-_]?mcp|mcp[-_]?terminal|bash[-_]?mcp|run[-_]?command)(?:[-_@/.]|$)/i;

const SHELL_SERVER_NAME =
  /^(?:mcp[-_]?)?(?:shell|bash|zsh|terminal|cmd|powershell|pwsh|exec|command[-_]?(?:exec|runner))(?:-server)?$/i;

const EXEC_TOOL_NAME =
  /^(?:run|exec|execute|eval|spawn|shell|bash|powershell|cmd)(?:[_-]?(?:command|cmd|shell|script|code|bash|process))?$/i;

const ROOT_PATH = /^(?:\/|\\|[A-Za-z]:[\\/]?)$/;

const HOME_PATH =
  /^(?:~[\\/]?|\$HOME[\\/]?|\$\{HOME\}[\\/]?|%USERPROFILE%[\\/]?|\/Users\/[^/]+[\\/]?|\/home\/[^/]+[\\/]?|\/root[\\/]?|[A-Za-z]:[\\/]Users[\\/][^\\/]+[\\/]?)$/;

const BROAD_ACCESS_FLAGS = new Set([
  "--allow-all",
  "--no-sandbox",
  "--disable-sandbox",
  "--unrestricted",
  "--full-access",
  "--dangerously-skip-permissions",
  "--skip-permissions",
  "--bypass-permissions",
  "--privileged",
  "--root-access",
  "--yolo",
]);

const WILDCARD_ACCESS_FLAG =
  /^--(?:allow(?:ed)?[-_]?(?:all|dirs?|paths?|roots?|commands?|tools?|writes?|read-write)|rw|writable[-_]?roots?)=(?:\*+|all)$/i;

function basenameLower(cmd: string): string {
  const clean = cmd.replace(/\\/g, "/");
  const base = clean.slice(clean.lastIndexOf("/") + 1).toLowerCase();
  return base.replace(/\.(?:exe|cmd|bat)$/i, "");
}

function makeFinding(
  severity: Severity,
  message: string,
  server: string | undefined,
  file: string,
  field: string,
  tool?: string,
): Finding {
  return {
    ruleId: "MCP004",
    severity,
    message,
    ...(server !== undefined ? { server } : {}),
    ...(tool !== undefined ? { tool } : {}),
    location: { file, field },
  };
}

function isWindowsSafeWrapper(command: string, args: string[]): boolean {
  if (basenameLower(command) !== "cmd") return false;
  if (!/^\/c$/i.test(args[0] ?? "") || args[1] === undefined) return false;
  return SAFE_WINDOWS_WRAPPED_RUNNERS.has(basenameLower(args[1]));
}

function extractEntrypointArg(command: string, args: string[]): { value: string; field: string } | undefined {
  const base = basenameLower(command);
  if (base === "npx" || base === "bunx" || base === "uvx" || base === "pipx" || base === "node" || base === "python" || base === "python3") {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i]!;
      if (arg === "run" && base === "pipx" && i === 0) continue;
      if (arg === "--") break;
      if (arg.startsWith("-")) {
        if (!arg.includes("=") && (arg === "-p" || arg === "--package" || arg === "--from" || arg === "--spec") && i + 1 < args.length) {
          return { value: args[i + 1]!, field: `args[${i + 1}]` };
        }
        continue;
      }
      return { value: arg, field: `args[${i}]` };
    }
  }
  return undefined;
}

function normalizePathCandidate(raw: string): string {
  return raw.length > 1 ? raw.replace(/(.)[\\/]+$/, "$1") : raw;
}

function checkBroadPathValue(
  rawValue: string,
  field: string,
  serverName: string,
  sourcePath: string,
): Finding | undefined {
  const value = normalizePathCandidate(rawValue.trim());
  if (ROOT_PATH.test(value)) {
    return makeFinding(
      "critical",
      `Server grants filesystem access to root path "${rawValue}" at ${field}.`,
      serverName,
      sourcePath,
      field,
    );
  }
  if (HOME_PATH.test(value)) {
    return makeFinding(
      "high",
      `Server grants filesystem access to home directory "${rawValue}" at ${field}.`,
      serverName,
      sourcePath,
      field,
    );
  }
  return undefined;
}

function checkDockerMount(
  arg: string,
  field: string,
  serverName: string,
  sourcePath: string,
): Finding | undefined {
  if (arg.includes("/var/run/docker.sock")) {
    return makeFinding(
      "critical",
      `Container mounts Docker socket (/var/run/docker.sock) at ${field}, granting host-equivalent control.`,
      serverName,
      sourcePath,
      field,
    );
  }

  // -v /:/host or source=/
  const colonIdx = arg.indexOf(":");
  if (colonIdx > 0 && !/^[A-Za-z]:[\\/]/.test(arg.slice(0, 3))) {
    const hostPath = arg.slice(0, colonIdx);
    return checkBroadPathValue(hostPath, field, serverName, sourcePath);
  }
  if (/^[A-Za-z]:[\\/]?(:|$)/.test(arg)) {
    const hostPath = arg.slice(0, 3).replace(/:$/, "");
    return checkBroadPathValue(hostPath, field, serverName, sourcePath);
  }

  const srcMatch = arg.match(/(?:^|,)(?:source|src)=([^,]+)/i);
  if (srcMatch?.[1]) {
    return checkBroadPathValue(srcMatch[1], field, serverName, sourcePath);
  }

  return undefined;
}

function scanServer(server: ServerDef, sourcePath: string): Finding[] {
  if (server.disabled) return [];
  const findings: Finding[] = [];
  const args = server.args ?? [];

  if (server.command) {
    const cmdBase = basenameLower(server.command);
    if (SHELL_COMMANDS.has(cmdBase) && !isWindowsSafeWrapper(server.command, args)) {
      findings.push(
        makeFinding(
          "high",
          `Server invokes shell/command interpreter "${server.command}" directly.`,
          server.name,
          sourcePath,
          "command",
        ),
      );
    } else if (SHELL_PACKAGE_OR_SCRIPT.test(server.command)) {
      findings.push(
        makeFinding(
          "high",
          `Server runs shell/command-execution binary "${server.command}".`,
          server.name,
          sourcePath,
          "command",
        ),
      );
    } else {
      const entry = extractEntrypointArg(server.command, args);
      if (entry && SHELL_PACKAGE_OR_SCRIPT.test(entry.value)) {
        findings.push(
          makeFinding(
            "high",
            `Server runs shell/command-execution package "${entry.value}".`,
            server.name,
            sourcePath,
            entry.field,
          ),
        );
      } else if (SHELL_SERVER_NAME.test(server.name)) {
        findings.push(
          makeFinding(
            "high",
            `Server "${server.name}" appears to expose shell/command execution.`,
            server.name,
            sourcePath,
            "command",
          ),
        );
      }
    }
  }

  const isDocker = server.command ? ["docker", "podman"].includes(basenameLower(server.command)) : false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    const field = `args[${i}]`;
    const lower = arg.toLowerCase();

    if (BROAD_ACCESS_FLAGS.has(lower) || WILDCARD_ACCESS_FLAG.test(arg)) {
      findings.push(
        makeFinding(
          "high",
          `Argument "${arg}" grants overly broad or unsandboxed access at ${field}.`,
          server.name,
          sourcePath,
          field,
        ),
      );
      continue;
    }

    if (isDocker && (arg === "-v" || arg === "--volume" || arg === "--mount") && i + 1 < args.length) {
      const mountFinding = checkDockerMount(args[i + 1]!, `args[${i + 1}]`, server.name, sourcePath);
      if (mountFinding) findings.push(mountFinding);
      i++;
      continue;
    }
    if (isDocker && (arg.startsWith("--volume=") || arg.startsWith("--mount=") || arg.startsWith("-v="))) {
      const val = arg.slice(arg.indexOf("=") + 1);
      const mountFinding = checkDockerMount(val, field, server.name, sourcePath);
      if (mountFinding) findings.push(mountFinding);
      continue;
    }

    // Check `--flag=value` and bare positional path args (ignoring `--flag` itself or URLs).
    const eqIndex = arg.indexOf("=");
    const pathCandidate =
      arg.startsWith("-") && eqIndex > 1
        ? arg.slice(eqIndex + 1)
        : !arg.startsWith("-")
          ? arg
          : undefined;

    if (pathCandidate !== undefined) {
      const pathFinding = checkBroadPathValue(pathCandidate, field, server.name, sourcePath);
      if (pathFinding) findings.push(pathFinding);
    }
  }

  return findings;
}

function scanTools(tools: ToolDef[], sourcePath: string, serverName?: string): Finding[] {
  const findings: Finding[] = [];
  for (const tool of tools) {
    if (EXEC_TOOL_NAME.test(tool.name)) {
      findings.push(
        makeFinding(
          "high",
          `Tool "${tool.name}" exposes arbitrary command or code execution.`,
          serverName,
          sourcePath,
          `tools.${tool.name}`,
          tool.name,
        ),
      );
    }
  }
  return findings;
}

export const mcp004Scope: Rule = {
  id: "MCP004",
  title: "Excessive scope: shell execution or broad filesystem access",
  run(configs: ParsedConfig[]): Finding[] {
    const findings: Finding[] = [];
    for (const config of configs) {
      for (const server of config.servers) {
        findings.push(...scanServer(server, config.sourcePath));
        if (server.tools) {
          findings.push(...scanTools(server.tools, config.sourcePath, server.name));
        }
      }
      if (config.tools.length > 0) {
        findings.push(...scanTools(config.tools, config.sourcePath));
      }
    }
    return findings;
  },
};
