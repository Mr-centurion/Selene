import type { Finding, ParsedConfig, Rule, ServerDef, Severity } from "../types.js";

const EXACT_SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const EXACT_PYPI_PIN = /^==\d+(?:\.\d+)*(?:(?:a|b|rc|post|dev)\d+)?(?:\+[0-9A-Za-z.-]+)?$/;
const COMMIT_SHA_REF = /#(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;
const DIGEST_PIN = /@sha256:[0-9a-f]{64}$/i;

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

const CURL_PIPE_SHELL =
  /(?:\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:sh|bash|zsh|dash|ksh|fish|ash|python\d*|node|perl|ruby|pwsh|powershell)\b|\b(?:sh|bash|zsh)\b[^\n]*<\(\s*(?:curl|wget)\b|\biex\b\s*\(\s*(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b|\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n]*\|\s*(?:iex|invoke-expression)\b)/i;

const GIT_URL_PATTERN =
  /^(?:git\+(?:https?|ssh|git):\/\/|ssh:\/\/git@|git:\/\/|github:[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+|https?:\/\/(?:github\.com|gitlab\.com|bitbucket\.org)\/[^/\s]+\/[^/\s#]+\.git(?:[#?].*)?$)/i;

const URL_IN_TEXT = /\bhttps?:\/\/[^\s"'<>]+/gi;

const NPM_VALUE_FLAGS = new Set([
  "-p",
  "--package",
  "-c",
  "--call",
  "--registry",
  "--cache",
  "--userconfig",
  "-w",
  "--workspace",
]);

const PYTHON_RUNNER_VALUE_FLAGS = new Set([
  "-p",
  "--python",
  "--index",
  "--index-url",
  "--extra-index-url",
  "--default-index",
  "--directory",
  "--project",
  "--cache-dir",
  "--pip-args",
]);

const DOCKER_VALUE_FLAGS = new Set(
  "-e --env --env-file -v --volume --mount --name -p --publish --network --net -w --workdir -u --user --entrypoint --platform -l --label --add-host --cpus -m --memory --pull --restart -h --hostname --dns --cap-add --cap-drop --device --gpus --ulimit --log-driver --log-opt --security-opt --tmpfs --ipc --pid --runtime --shm-size --stop-signal --expose --group-add".split(
    " ",
  ),
);

function basenameLower(cmd: string): string {
  const clean = cmd.replace(/\\/g, "/");
  const base = clean.slice(clean.lastIndexOf("/") + 1).toLowerCase();
  return base.replace(/\.(?:exe|cmd|bat)$/i, "");
}

function makeFinding(
  severity: Severity,
  message: string,
  server: string,
  file: string,
  field: string,
): Finding {
  return {
    ruleId: "MCP008",
    severity,
    message,
    server,
    location: { file, field },
  };
}

function isLocalHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return LOCAL_HOSTS.has(lower) || lower.endsWith(".localhost");
}

function checkHttpUrl(
  rawUrl: string,
  field: string,
  serverName: string,
  sourcePath: string,
): Finding | undefined {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return undefined;
  }
  if (parsed.protocol !== "http:" || isLocalHostname(parsed.hostname)) {
    return undefined;
  }
  return makeFinding(
    "high",
    `Remote MCP endpoint uses unencrypted http:// (${parsed.hostname}). Use https:// instead.`,
    serverName,
    sourcePath,
    field,
  );
}

function unwrapRunnerCommand(
  command: string,
  args: string[],
): { runner: string; args: string[]; argOffset: number } {
  let base = basenameLower(command);
  let rest = args;
  let offset = 0;

  if (base === "cmd" && /^\/c$/i.test(rest[0] ?? "") && rest[1] !== undefined) {
    base = basenameLower(rest[1]);
    rest = rest.slice(2);
    offset += 2;
  }

  if (base === "env") {
    let i = 0;
    while (i < rest.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(rest[i]!) || rest[i]!.startsWith("-"))) {
      i++;
    }
    if (rest[i] !== undefined) {
      base = basenameLower(rest[i]!);
      rest = rest.slice(i + 1);
      offset += i + 1;
    }
  }

  return { runner: base, args: rest, argOffset: offset };
}

function isLocalPathSpec(spec: string): boolean {
  return (
    spec.startsWith("./") ||
    spec.startsWith("../") ||
    spec.startsWith("/") ||
    /^[A-Za-z]:[\\/]/.test(spec) ||
    spec.startsWith("file:")
  );
}

function checkGitSpec(
  spec: string,
  field: string,
  serverName: string,
  sourcePath: string,
): Finding | undefined {
  if (!GIT_URL_PATTERN.test(spec)) return undefined;
  if (COMMIT_SHA_REF.test(spec)) return undefined;
  return makeFinding(
    "high",
    `Git source "${spec}" is not pinned to a full commit SHA.`,
    serverName,
    sourcePath,
    field,
  );
}

function checkNpmPackageSpec(
  spec: string,
  runner: string,
  field: string,
  serverName: string,
  sourcePath: string,
): Finding | undefined {
  const gitFinding = checkGitSpec(spec, field, serverName, sourcePath);
  if (gitFinding) return gitFinding;
  if (GIT_URL_PATTERN.test(spec) || isLocalPathSpec(spec)) return undefined;

  const searchFrom = spec.startsWith("@") ? spec.indexOf("/") + 1 : 0;
  if (spec.startsWith("@") && searchFrom === 0) return undefined;

  const atIndex = spec.indexOf("@", searchFrom);
  if (atIndex === -1) {
    return makeFinding(
      "high",
      `Unpinned ${runner} package "${spec}" has no version specified.`,
      serverName,
      sourcePath,
      field,
    );
  }

  const version = spec.slice(atIndex + 1);
  if (version === "latest" || !EXACT_SEMVER.test(version)) {
    return makeFinding(
      "high",
      `Unpinned ${runner} package "${spec}" does not use an exact semver version.`,
      serverName,
      sourcePath,
      field,
    );
  }

  return undefined;
}

function checkPyPackageSpec(
  spec: string,
  runner: string,
  field: string,
  serverName: string,
  sourcePath: string,
): Finding | undefined {
  const gitFinding = checkGitSpec(spec, field, serverName, sourcePath);
  if (gitFinding) return gitFinding;
  if (GIT_URL_PATTERN.test(spec) || isLocalPathSpec(spec)) return undefined;

  // Strip extras like pkg[extra]==1.0.0
  const cleaned = spec.replace(/\[[^\]]+\]/, "");
  const eqMatch = cleaned.match(/^([A-Za-z0-9._-]+)(==.+)$/);
  if (eqMatch) {
    if (!EXACT_PYPI_PIN.test(eqMatch[2]!)) {
      return makeFinding(
        "high",
        `Unpinned ${runner} package "${spec}" does not use an exact version pin.`,
        serverName,
        sourcePath,
        field,
      );
    }
    return undefined;
  }

  const atMatch = cleaned.match(/^([A-Za-z0-9._-]+)@(.+)$/);
  if (atMatch) {
    const version = atMatch[2]!;
    if (version === "latest" || !EXACT_SEMVER.test(version)) {
      return makeFinding(
        "high",
        `Unpinned ${runner} package "${spec}" does not use an exact version.`,
        serverName,
        sourcePath,
        field,
      );
    }
    return undefined;
  }

  return makeFinding(
    "high",
    `Unpinned ${runner} package "${spec}" does not use an exact version (==x.y.z).`,
    serverName,
    sourcePath,
    field,
  );
}

function checkNpmRunner(
  runner: string,
  args: string[],
  argOffset: number,
  serverName: string,
  sourcePath: string,
): Finding[] {
  const findings: Finding[] = [];
  let sawPrimary = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    const field = `args[${argOffset + i}]`;

    if (arg === "--") break;

    if (arg.startsWith("-")) {
      const eq = arg.indexOf("=");
      if (eq !== -1) {
        const flag = arg.slice(0, eq);
        if (flag === "-p" || flag === "--package") {
          const f = checkNpmPackageSpec(arg.slice(eq + 1), runner, field, serverName, sourcePath);
          if (f) findings.push(f);
          sawPrimary = true;
        }
        continue;
      }
      if (NPM_VALUE_FLAGS.has(arg) && i + 1 < args.length) {
        if (arg === "-p" || arg === "--package") {
          const f = checkNpmPackageSpec(
            args[i + 1]!,
            runner,
            `args[${argOffset + i + 1}]`,
            serverName,
            sourcePath,
          );
          if (f) findings.push(f);
          sawPrimary = true;
        }
        i++;
      }
      continue;
    }

    if (!sawPrimary) {
      const f = checkNpmPackageSpec(arg, runner, field, serverName, sourcePath);
      if (f) findings.push(f);
      break;
    }
  }

  return findings;
}

function checkPythonRunner(
  runner: string,
  args: string[],
  argOffset: number,
  serverName: string,
  sourcePath: string,
): Finding[] {
  const findings: Finding[] = [];
  let startIndex = 0;
  if (runner === "pipx" && args[0] === "run") {
    startIndex = 1;
  }

  let fromChecked = false;
  for (let i = startIndex; i < args.length; i++) {
    const arg = args[i]!;
    const field = `args[${argOffset + i}]`;

    if (arg === "--") break;

    if (arg.startsWith("-")) {
      const eq = arg.indexOf("=");
      if (eq !== -1) {
        const flag = arg.slice(0, eq);
        if (flag === "--from" || flag === "--spec" || flag === "--with") {
          const f = checkPyPackageSpec(arg.slice(eq + 1), runner, field, serverName, sourcePath);
          if (f) findings.push(f);
          if (flag === "--from" || flag === "--spec") fromChecked = true;
        }
        continue;
      }
      if ((arg === "--from" || arg === "--spec" || arg === "--with") && i + 1 < args.length) {
        const f = checkPyPackageSpec(
          args[i + 1]!,
          runner,
          `args[${argOffset + i + 1}]`,
          serverName,
          sourcePath,
        );
        if (f) findings.push(f);
        if (arg === "--from" || arg === "--spec") fromChecked = true;
        i++;
        continue;
      }
      if (PYTHON_RUNNER_VALUE_FLAGS.has(arg) && i + 1 < args.length) {
        i++;
      }
      continue;
    }

    if (!fromChecked) {
      const f = checkPyPackageSpec(arg, runner, field, serverName, sourcePath);
      if (f) findings.push(f);
    }
    break;
  }

  return findings;
}

function checkDocker(
  args: string[],
  argOffset: number,
  serverName: string,
  sourcePath: string,
): Finding[] {
  const subIndex = args.findIndex((a) => !a.startsWith("-"));
  if (subIndex === -1) return [];
  const sub = args[subIndex]!;
  if (sub !== "run" && sub !== "create" && sub !== "pull") return [];

  for (let i = subIndex + 1; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--") break;
    if (arg.startsWith("-")) {
      if (!arg.includes("=") && DOCKER_VALUE_FLAGS.has(arg) && i + 1 < args.length) {
        i++;
      }
      continue;
    }

    const field = `args[${argOffset + i}]`;
    if (DIGEST_PIN.test(arg)) return [];

    const lastSlash = arg.lastIndexOf("/");
    const tail = lastSlash === -1 ? arg : arg.slice(lastSlash + 1);
    const colon = tail.indexOf(":");
    if (colon === -1) {
      return [
        makeFinding(
          "high",
          `Docker image "${arg}" has no tag or digest (defaults to mutable :latest).`,
          serverName,
          sourcePath,
          field,
        ),
      ];
    }

    const tag = tail.slice(colon + 1).toLowerCase();
    if (tag === "latest") {
      return [
        makeFinding(
          "high",
          `Docker image "${arg}" uses mutable :latest tag instead of a specific version or digest.`,
          serverName,
          sourcePath,
          field,
        ),
      ];
    }

    return [];
  }

  return [];
}

function scanServer(server: ServerDef, sourcePath: string): Finding[] {
  if (server.disabled) return [];
  const findings: Finding[] = [];

  if (server.url) {
    const httpFinding = checkHttpUrl(server.url, "url", server.name, sourcePath);
    if (httpFinding) findings.push(httpFinding);
  }

  const args = server.args ?? [];
  if (server.command) {
    const fullCmd = [server.command, ...args].join(" ");
    if (CURL_PIPE_SHELL.test(fullCmd)) {
      findings.push(
        makeFinding(
          "critical",
          `Server launches a download-and-execute shell pipeline ("curl|sh" style).`,
          server.name,
          sourcePath,
          "command",
        ),
      );
    }

    const { runner, args: runnerArgs, argOffset } = unwrapRunnerCommand(server.command, args);
    if (runner === "npx" || runner === "bunx") {
      findings.push(...checkNpmRunner(runner, runnerArgs, argOffset, server.name, sourcePath));
    } else if (runner === "uvx" || runner === "pipx") {
      findings.push(...checkPythonRunner(runner, runnerArgs, argOffset, server.name, sourcePath));
    } else if (runner === "docker" || runner === "podman") {
      findings.push(...checkDocker(runnerArgs, argOffset, server.name, sourcePath));
    }
  }

  // Catch standalone git URLs or remote http:// URLs in args not already covered.
  const reportedFields = new Set(findings.map((f) => f.location?.field));
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    const field = `args[${i}]`;
    if (reportedFields.has(field)) continue;

    const gitFinding = checkGitSpec(arg, field, server.name, sourcePath);
    if (gitFinding) {
      findings.push(gitFinding);
      continue;
    }

    for (const urlMatch of arg.match(URL_IN_TEXT) ?? []) {
      const httpFinding = checkHttpUrl(urlMatch, field, server.name, sourcePath);
      if (httpFinding) findings.push(httpFinding);
    }
  }

  return findings;
}

export const mcp008Sources: Rule = {
  id: "MCP008",
  title: "Unpinned or insecure MCP server source",
  run(configs: ParsedConfig[]): Finding[] {
    return configs.flatMap((config) =>
      config.servers.flatMap((server) => scanServer(server, config.sourcePath)),
    );
  },
};
