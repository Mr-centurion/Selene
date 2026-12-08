import type { ServerDef } from "./types.js";

export interface ServerPackageRef {
  ecosystem: "npm" | "pypi";
  name: string;
  version?: string;
  field: string;
}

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

function basenameLower(cmd: string): string {
  const clean = cmd.replace(/\\/g, "/");
  const base = clean.slice(clean.lastIndexOf("/") + 1).toLowerCase();
  return base.replace(/\.(?:exe|cmd|bat)$/i, "");
}

function unwrapRunner(
  command: string,
  args: readonly string[],
): { runner: string; args: readonly string[]; argOffset: number } {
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

function isLocalOrGitSpec(spec: string): boolean {
  return (
    spec.startsWith("./") ||
    spec.startsWith("../") ||
    spec.startsWith("/") ||
    /^[A-Za-z]:[\\/]/.test(spec) ||
    spec.startsWith("file:") ||
    /^(?:git\+|ssh:\/\/|git:\/\/|github:|https?:\/\/)/i.test(spec)
  );
}

function parseNpmSpec(spec: string, field: string): ServerPackageRef | undefined {
  if (isLocalOrGitSpec(spec)) return undefined;
  const searchFrom = spec.startsWith("@") ? spec.indexOf("/") + 1 : 0;
  if (spec.startsWith("@") && searchFrom === 0) return undefined;

  const atIndex = spec.indexOf("@", searchFrom);
  if (atIndex === -1) {
    return { ecosystem: "npm", name: spec, field };
  }
  return {
    ecosystem: "npm",
    name: spec.slice(0, atIndex),
    version: spec.slice(atIndex + 1),
    field,
  };
}

function parsePySpec(spec: string, field: string): ServerPackageRef | undefined {
  if (isLocalOrGitSpec(spec)) return undefined;
  const cleaned = spec.replace(/\[[^\]]+\]/, "");
  const match = cleaned.match(/^([A-Za-z0-9._-]+)(?:(==|>=|<=|~=|!=|@)(.+))?$/);
  if (!match) return undefined;
  const name = match[1]!;
  const op = match[2];
  const ver = match[3];
  return {
    ecosystem: "pypi",
    name,
    ...(ver !== undefined ? { version: op === "==" || op === "@" ? ver : `${op}${ver}` } : {}),
    field,
  };
}

/** Extracts npm/PyPI package specs launched via npx, bunx, uvx, or pipx. */
export function extractServerPackages(server: ServerDef): ServerPackageRef[] {
  if (!server.command) return [];
  const { runner, args, argOffset } = unwrapRunner(server.command, server.args ?? []);
  const refs: ServerPackageRef[] = [];

  if (runner === "npx" || runner === "bunx") {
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
            const ref = parseNpmSpec(arg.slice(eq + 1), field);
            if (ref) refs.push(ref);
            sawPrimary = true;
          }
          continue;
        }
        if (NPM_VALUE_FLAGS.has(arg) && i + 1 < args.length) {
          if (arg === "-p" || arg === "--package") {
            const ref = parseNpmSpec(args[i + 1]!, `args[${argOffset + i + 1}]`);
            if (ref) refs.push(ref);
            sawPrimary = true;
          }
          i++;
        }
        continue;
      }
      if (!sawPrimary) {
        const ref = parseNpmSpec(arg, field);
        if (ref) refs.push(ref);
      }
      break;
    }
  } else if (runner === "uvx" || runner === "pipx") {
    let startIndex = runner === "pipx" && args[0] === "run" ? 1 : 0;
    let fromSeen = false;
    for (let i = startIndex; i < args.length; i++) {
      const arg = args[i]!;
      const field = `args[${argOffset + i}]`;
      if (arg === "--") break;
      if (arg.startsWith("-")) {
        const eq = arg.indexOf("=");
        if (eq !== -1) {
          const flag = arg.slice(0, eq);
          if (flag === "--from" || flag === "--spec" || flag === "--with") {
            const ref = parsePySpec(arg.slice(eq + 1), field);
            if (ref) refs.push(ref);
            if (flag === "--from" || flag === "--spec") fromSeen = true;
          }
          continue;
        }
        if ((arg === "--from" || arg === "--spec" || arg === "--with") && i + 1 < args.length) {
          const ref = parsePySpec(args[i + 1]!, `args[${argOffset + i + 1}]`);
          if (ref) refs.push(ref);
          if (arg === "--from" || arg === "--spec") fromSeen = true;
          i++;
          continue;
        }
        if (PYTHON_RUNNER_VALUE_FLAGS.has(arg) && i + 1 < args.length) {
          i++;
        }
        continue;
      }
      if (!fromSeen) {
        const ref = parsePySpec(arg, field);
        if (ref) refs.push(ref);
      }
      break;
    }
  }

  return refs;
}
