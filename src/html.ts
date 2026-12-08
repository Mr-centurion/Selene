import { SEVERITIES, computeRiskScore } from "./engine.js";
import { redactArgsSecrets, redactUrlSecrets } from "./rules/mcp006-secrets.js";
import { RULE_CATALOG } from "./sarif.js";
import type { Finding, ParsedConfig, ServerDef, Severity, ToolDef } from "./types.js";

export interface HtmlReportOptions {
  configs: readonly ParsedConfig[];
  findings: readonly Finding[];
  version?: string;
  mode?: "scan" | "verify";
  lockfile?: string;
}

const RULE_TITLE_MAP = new Map(RULE_CATALOG.map((r) => [r.id, r.title]));

const RULE_NEXT_STEPS: Record<string, string> = {
  MCP001:
    "Inspect the flagged tool description or input schema for hidden directives or invisible Unicode, remove untrusted instructions, and replace or pin the server.",
  MCP002:
    "Review what changed relative to selene.lock.json. Reject unexpected server or tool mutations, audit the upstream package diff, and re-run `selene pin` only after verifying trusted updates.",
  MCP003:
    "Remove or isolate tools whose descriptions reference, intercept, or override other tools, and separate untrusted servers from sensitive toolchains.",
  MCP004:
    "Replace raw shell commands and broad filesystem roots (`/`, `~`, `$HOME`) with purpose-built servers, explicit workspace subdirectories, and least-privilege flags.",
  MCP005:
    "Break the lethal trifecta by removing or isolating at least one leg (private data access, untrusted content ingestion, or external communication) across separate agent configs.",
  MCP006:
    "Revoke and rotate the exposed credential immediately, remove it from configs/args/URLs, and inject secrets at runtime via `${VAR}` or `${input:...}` placeholders.",
  MCP007:
    "Remove known-malicious packages (such as `postmark-mcp`), upgrade vulnerable packages past fixed versions, and double-check exact `@modelcontextprotocol/*` package names against typosquats.",
  MCP008:
    "Pin npm/PyPI packages to exact versions (`@x.y.z` / `==x.y.z`), Docker images to immutable version tags or `@sha256:` digests, Git refs to full commit SHAs, and switch remote endpoints to `https://`.",
};

/** Escapes all HTML special characters so dynamic text never renders as markup. */
export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Formats a server's command+args or URL with embedded secrets redacted. */
export function formatServerTarget(server: ServerDef): string {
  if (server.command !== undefined) {
    const safeArgs = server.args !== undefined ? redactArgsSecrets(server.args) : [];
    return [server.command, ...safeArgs].join(" ");
  }
  if (server.url !== undefined) {
    return redactUrlSecrets(server.url);
  }
  return "(no command or url)";
}

function collectTools(configs: readonly ParsedConfig[]): { source: string; server?: string; tool: ToolDef }[] {
  const collected: { source: string; server?: string; tool: ToolDef }[] = [];
  for (const cfg of configs) {
    for (const tool of cfg.tools) {
      collected.push({ source: cfg.sourcePath, tool });
    }
    for (const server of cfg.servers) {
      if (server.tools) {
        for (const tool of server.tools) {
          collected.push({ source: cfg.sourcePath, server: server.name, tool });
        }
      }
    }
  }
  return collected;
}

function formatLocationText(finding: Finding): string {
  const parts: string[] = [];
  if (finding.location?.file) {
    parts.push(
      finding.location.line !== undefined
        ? `${finding.location.file}:${finding.location.line}`
        : finding.location.file,
    );
  }
  if (finding.location?.field) {
    parts.push(finding.location.field);
  }
  return parts.length > 0 ? parts.join(" › ") : "—";
}

function renderFindingCard(finding: Finding): string {
  const ruleTitle = RULE_TITLE_MAP.get(finding.ruleId) ?? "Security check";
  const nextStep =
    RULE_NEXT_STEPS[finding.ruleId] ??
    "Review this finding manually and restrict configuration scope or update the affected dependency.";
  const subjectParts = [finding.server, finding.tool].filter(Boolean);
  const subject = subjectParts.length > 0 ? subjectParts.join(" / ") : "—";
  const locationText = formatLocationText(finding);

  return `<article class="card severity-${escapeHtml(finding.severity)}">
  <div class="card-head">
    <div class="card-title-group">
      <span class="badge sev-${escapeHtml(finding.severity)}">${escapeHtml(finding.severity.toUpperCase())}</span>
      <span class="rule-id">${escapeHtml(finding.ruleId)}</span>
      <span class="rule-title">${escapeHtml(ruleTitle)}</span>
    </div>
  </div>
  <p class="card-message">${escapeHtml(finding.message)}</p>
  <dl class="card-meta">
    <div><dt>Server / Tool</dt><dd><code>${escapeHtml(subject)}</code></dd></div>
    <div><dt>Location</dt><dd><code>${escapeHtml(locationText)}</code></dd></div>
  </dl>
  <p class="next-step"><strong>What to do next:</strong> ${escapeHtml(nextStep)}</p>
</article>`;
}

const REPORT_CSS = `
:root {
  color-scheme: light dark;
  --bg: #f6f8fa;
  --surface: #ffffff;
  --surface-alt: #f0f3f6;
  --border: #d0d7de;
  --text: #1f2328;
  --muted: #59636e;
  --code-bg: #eff1f3;
  --accent: #0969da;
  --sev-critical: #b60205;
  --sev-critical-bg: #ffebe9;
  --sev-high: #bc4c00;
  --sev-high-bg: #fff1e5;
  --sev-medium: #9a6700;
  --sev-medium-bg: #fff8c5;
  --sev-low: #0969da;
  --sev-low-bg: #ddf4ff;
  --sev-info: #59636e;
  --sev-info-bg: #eaeef2;
  --sev-none: #1a7f37;
  --sev-none-bg: #dafbe1;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d1117;
    --surface: #161b22;
    --surface-alt: #1f242c;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --code-bg: #21262d;
    --accent: #58a6ff;
    --sev-critical: #ff7b72;
    --sev-critical-bg: #3d1417;
    --sev-high: #ffa657;
    --sev-high-bg: #3b2009;
    --sev-medium: #e3b341;
    --sev-medium-bg: #332707;
    --sev-low: #79c0ff;
    --sev-low-bg: #112a45;
    --sev-info: #8b949e;
    --sev-info-bg: #21262d;
    --sev-none: #56d364;
    --sev-none-bg: #12331b;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.5;
}
.container {
  max-width: 1040px;
  margin: 0 auto;
  padding: 2rem 1.25rem 3rem;
}
header.report-header {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1.25rem 1.5rem;
  margin-bottom: 1.5rem;
}
.header-top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 1rem;
}
.brand {
  font-size: 0.8rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--muted);
}
h1 {
  margin: 0.15rem 0 0;
  font-size: 1.45rem;
  line-height: 1.25;
}
.risk-pill {
  display: inline-flex;
  align-items: center;
  gap: 0.6rem;
  padding: 0.5rem 0.9rem;
  border-radius: 8px;
  font-weight: 700;
  font-size: 0.95rem;
  border: 1px solid var(--border);
}
.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 0.75rem 1.25rem;
  margin: 1rem 0 0;
  padding-top: 1rem;
  border-top: 1px solid var(--border);
}
.meta-grid dt {
  font-size: 0.75rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
}
.meta-grid dd {
  margin: 0.15rem 0 0;
  font-size: 0.92rem;
  overflow-wrap: anywhere;
}
.summary-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
  gap: 0.75rem;
  margin-bottom: 1.75rem;
}
.stat-box {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.75rem 0.9rem;
}
.stat-label {
  font-size: 0.75rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
}
.stat-value {
  font-size: 1.5rem;
  font-weight: 700;
  margin-top: 0.1rem;
}
section {
  margin-bottom: 2rem;
}
h2 {
  font-size: 1.12rem;
  margin: 0 0 0.75rem;
  display: flex;
  align-items: center;
  gap: 0.5rem;
}
.empty-state {
  background: var(--sev-none-bg);
  color: var(--sev-none);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1.15rem 1.25rem;
  font-weight: 600;
}
.cards {
  display: grid;
  gap: 0.85rem;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-left-width: 4px;
  border-radius: 8px;
  padding: 1rem 1.15rem;
}
.card.severity-critical { border-left-color: var(--sev-critical); }
.card.severity-high { border-left-color: var(--sev-high); }
.card.severity-medium { border-left-color: var(--sev-medium); }
.card.severity-low { border-left-color: var(--sev-low); }
.card.severity-info { border-left-color: var(--sev-info); }
.card-title-group {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem;
}
.badge {
  display: inline-block;
  font-size: 0.72rem;
  font-weight: 700;
  letter-spacing: 0.04em;
  padding: 0.15rem 0.5rem;
  border-radius: 999px;
}
.sev-critical { color: var(--sev-critical); background: var(--sev-critical-bg); }
.sev-high { color: var(--sev-high); background: var(--sev-high-bg); }
.sev-medium { color: var(--sev-medium); background: var(--sev-medium-bg); }
.sev-low { color: var(--sev-low); background: var(--sev-low-bg); }
.sev-info { color: var(--sev-info); background: var(--sev-info-bg); }
.sev-none { color: var(--sev-none); background: var(--sev-none-bg); }
.rule-id {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-weight: 700;
  font-size: 0.9rem;
}
.rule-title {
  font-weight: 600;
}
.card-message {
  margin: 0.65rem 0;
  overflow-wrap: anywhere;
}
.card-meta {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 0.5rem 1rem;
  margin: 0.65rem 0;
  padding: 0.6rem 0.75rem;
  background: var(--surface-alt);
  border-radius: 6px;
}
.card-meta dt {
  font-size: 0.72rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
}
.card-meta dd {
  margin: 0.1rem 0 0;
  overflow-wrap: anywhere;
}
.next-step {
  margin: 0.65rem 0 0;
  font-size: 0.9rem;
  color: var(--muted);
}
.next-step strong {
  color: var(--text);
}
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.86em;
  background: var(--code-bg);
  padding: 0.1rem 0.35rem;
  border-radius: 4px;
  overflow-wrap: anywhere;
}
.table-wrap {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow-x: auto;
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.9rem;
}
th, td {
  text-align: left;
  padding: 0.65rem 0.9rem;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
tr:last-child td { border-bottom: none; }
th {
  background: var(--surface-alt);
  font-size: 0.76rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
}
footer {
  margin-top: 2.5rem;
  padding-top: 1rem;
  border-top: 1px solid var(--border);
  font-size: 0.82rem;
  color: var(--muted);
}
`;

/** Renders a self-contained HTML security report with strict escaping and zero scripts/network calls. */
export function toHtml(options: HtmlReportOptions): string {
  const { configs, findings, version = "0.1.0", mode = "scan", lockfile } = options;
  const risk = computeRiskScore(findings);

  const fileList = configs.map((c) => c.sourcePath).join(", ");
  const clientTypes = [...new Set(configs.map((c) => c.client))].join(", ");

  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const grouped: Record<Severity, Finding[]> = {
    critical: [],
    high: [],
    medium: [],
    low: [],
    info: [],
  };
  for (const f of findings) {
    counts[f.severity]++;
    grouped[f.severity].push(f);
  }

  const summaryBoxes = [
    `<div class="stat-box"><div class="stat-label">Total Findings</div><div class="stat-value">${findings.length}</div></div>`,
    ...SEVERITIES.map(
      (sev) =>
        `<div class="stat-box"><div class="stat-label">${escapeHtml(sev)}</div><div class="stat-value">${counts[sev]}</div></div>`,
    ),
  ].join("\n    ");

  const findingsMarkup =
    findings.length === 0
      ? `<div class="empty-state">No findings detected. Configuration passed all active Selene checks.</div>`
      : SEVERITIES.filter((sev) => grouped[sev].length > 0)
          .map(
            (sev) => `<div class="severity-group">
  <h3><span class="badge sev-${escapeHtml(sev)}">${escapeHtml(sev.toUpperCase())}</span> (${grouped[sev].length})</h3>
  <div class="cards">
    ${grouped[sev].map(renderFindingCard).join("\n    ")}
  </div>
</div>`,
          )
          .join("\n");

  const allServers = configs.flatMap((cfg) =>
    cfg.servers.map((server) => ({ sourcePath: cfg.sourcePath, server })),
  );

  const serversSection =
    allServers.length === 0
      ? `<p class="empty-note">No MCP servers defined in this input.</p>`
      : `<div class="table-wrap"><table>
  <thead><tr><th>Name</th><th>Transport</th><th>Command or URL (secrets redacted)</th>${configs.length > 1 ? "<th>Source</th>" : ""}</tr></thead>
  <tbody>
    ${allServers
      .map(({ sourcePath, server }) => {
        const disabledTag = server.disabled ? ` <span class="badge sev-info">disabled</span>` : "";
        const target = formatServerTarget(server);
        const sourceCol = configs.length > 1 ? `<td><code>${escapeHtml(sourcePath)}</code></td>` : "";
        return `<tr>
      <td><code>${escapeHtml(server.name)}</code>${disabledTag}</td>
      <td><code>${escapeHtml(server.transport)}</code></td>
      <td><code>${escapeHtml(target)}</code></td>${sourceCol}
    </tr>`;
      })
      .join("\n    ")}
  </tbody>
</table></div>`;

  const allTools = collectTools(configs);
  const toolsSection =
    allTools.length === 0
      ? ""
      : `<section>
  <h2>Tools (${allTools.length})</h2>
  <div class="table-wrap"><table>
    <thead><tr><th>Tool</th>${configs.some((c) => c.servers.some((s) => s.tools?.length)) ? "<th>Server</th>" : ""}<th>Description</th></tr></thead>
    <tbody>
      ${allTools
        .map(({ server, tool }) => {
          const hasServerTools = configs.some((c) => c.servers.some((s) => s.tools?.length));
          const serverCell = hasServerTools
            ? `<td><code>${escapeHtml(server ?? "—")}</code></td>`
            : "";
          return `<tr>
        <td><code>${escapeHtml(tool.name)}</code></td>${serverCell}
        <td>${escapeHtml(tool.description ?? "—")}</td>
      </tr>`;
        })
        .join("\n      ")}
    </tbody>
  </table></div>
</section>`;

  const lockMeta = lockfile
    ? `<div><dt>Lockfile</dt><dd><code>${escapeHtml(lockfile)}</code></dd></div>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
  <title>Selene Security Report — ${escapeHtml(fileList)}</title>
  <style>${REPORT_CSS}</style>
</head>
<body>
  <main class="container">
    <header class="report-header">
      <div class="header-top">
        <div>
          <div class="brand">Selene MCP Security Report (${escapeHtml(mode)})</div>
          <h1>${escapeHtml(fileList)}</h1>
        </div>
        <div class="risk-pill sev-${escapeHtml(risk.level)}">
          <span>Risk Level: ${escapeHtml(risk.level.toUpperCase())}</span>
          <span>Score: ${risk.score}/100</span>
        </div>
      </div>
      <dl class="meta-grid">
        <div><dt>Scanned File${configs.length > 1 ? "s" : ""}</dt><dd><code>${escapeHtml(fileList)}</code></dd></div>
        <div><dt>Client Type</dt><dd><code>${escapeHtml(clientTypes || "unknown")}</code></dd></div>
        ${lockMeta}
        <div><dt>Risk Summary</dt><dd>${escapeHtml(risk.level.toUpperCase())} (${risk.score}/100)</dd></div>
      </dl>
    </header>

    <section aria-label="Severity summary">
      <div class="summary-strip">
        ${summaryBoxes}
      </div>
    </section>

    <section>
      <h2>Findings (${findings.length})</h2>
      ${findingsMarkup}
    </section>

    <section>
      <h2>Servers (${allServers.length})</h2>
      ${serversSection}
    </section>

    ${toolsSection}

    <footer>
      Generated locally by Selene v${escapeHtml(version)} — deterministic, offline analysis with zero network calls or telemetry.
    </footer>
  </main>
</body>
</html>
`;
}
