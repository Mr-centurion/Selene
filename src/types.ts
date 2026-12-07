export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type ClientKind =
  | "claude-desktop"
  | "claude-code"
  | "cursor"
  | "vscode"
  | "windsurf"
  | "tools-list";

export type Transport = "stdio" | "http" | "sse" | "unknown";

export interface ToolDef {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
  raw: Record<string, unknown>;
}

export interface ServerDef {
  name: string;
  transport: Transport;
  command?: string;
  args?: string[];
  url?: string;
  env?: Record<string, string>;
  headers?: Record<string, string>;
  tools?: ToolDef[];
  disabled?: boolean;
  raw: Record<string, unknown>;
}

export interface ParsedConfig {
  client: ClientKind;
  sourcePath: string;
  serverName?: string;
  servers: ServerDef[];
  tools: ToolDef[];
  raw: unknown;
}

export interface FindingLocation {
  file: string;
  line?: number;
  column?: number;
  field?: string;
}

export interface Finding {
  ruleId: string;
  severity: Severity;
  message: string;
  server?: string;
  tool?: string;
  location?: FindingLocation;
}

export interface Rule {
  id: string;
  title: string;
  run(ctx: ParsedConfig[]): Finding[];
}
