import { readFileSync } from "node:fs";
import path from "node:path";
import { runRules } from "./engine.js";
import { parseConfig } from "./parsers.js";

const EVAL_RULE_IDS = ["MCP001", "MCP003", "MCP004", "MCP005", "MCP006", "MCP007", "MCP008"] as const;
type EvalRuleId = (typeof EVAL_RULE_IDS)[number];

interface RuleStats {
  tp: number;
  fp: number;
  fn: number;
}

interface CorpusCase {
  id: string;
  filePath: string;
  expectedRules: string[];
}

interface CorpusSpec {
  name: string;
  authorship: string;
  cases: CorpusCase[];
}

interface CorpusManifestItem {
  id: string;
  file: string;
  expect: { rule: string }[];
}

interface StarterManifest {
  cases: Record<string, string[]>;
}

function emptyStatsMap(): Record<EvalRuleId, RuleStats> {
  return {
    MCP001: { tp: 0, fp: 0, fn: 0 },
    MCP003: { tp: 0, fp: 0, fn: 0 },
    MCP004: { tp: 0, fp: 0, fn: 0 },
    MCP005: { tp: 0, fp: 0, fn: 0 },
    MCP006: { tp: 0, fp: 0, fn: 0 },
    MCP007: { tp: 0, fp: 0, fn: 0 },
    MCP008: { tp: 0, fp: 0, fn: 0 },
  };
}

function formatRatio(num: number, den: number): string {
  if (den === 0) return "—";
  return `${((num / den) * 100).toFixed(1)}%`;
}

function loadCorpusCases(): CorpusCase[] {
  const root = path.resolve(process.cwd(), "corpus");
  const manifest = JSON.parse(readFileSync(path.join(root, "manifest.json"), "utf8")) as CorpusManifestItem[];
  return manifest.map((item) => ({
    id: item.id,
    filePath: path.join(root, item.file),
    expectedRules: [...new Set(item.expect.map((e) => e.rule))],
  }));
}

function loadStarterCases(): CorpusCase[] {
  const root = path.resolve(process.cwd(), "corpus-starter");
  const manifest = JSON.parse(readFileSync(path.join(root, "manifest.json"), "utf8")) as StarterManifest;
  return Object.entries(manifest.cases).map(([relPath, expectedRules]) => ({
    id: relPath,
    filePath: path.join(root, relPath),
    expectedRules: [...new Set(expectedRules)],
  }));
}

function loadRealisticCases(): CorpusCase[] {
  const root = path.resolve(process.cwd(), "corpus/realistic");
  const definitions: [string, string[]][] = [
    ["01-filesystem.json", []],
    ["02-github.json", ["MCP008"]],
    ["03-playwright.json", []],
    ["04-postgres.json", []],
    ["05-slack.json", []],
    ["06-brave-search.json", ["MCP008"]],
    ["07-remote-https.json", []],
    ["08-docker-sqlite.json", []],
    ["09-vscode-inputs/.vscode/mcp.json", []],
    ["10-mixed-multi-server.json", ["MCP008"]],
  ];
  return definitions.map(([relPath, expectedRules]) => ({
    id: relPath,
    filePath: path.join(root, relPath),
    expectedRules,
  }));
}

function renderTable(stats: Record<EvalRuleId, RuleStats>): string[] {
  const lines = [
    "| Rule | TP | FP | FN | Precision | Recall |",
    "|---|---:|---:|---:|---:|---:|",
  ];
  let totalTp = 0;
  let totalFp = 0;
  let totalFn = 0;

  for (const ruleId of EVAL_RULE_IDS) {
    const s = stats[ruleId];
    totalTp += s.tp;
    totalFp += s.fp;
    totalFn += s.fn;
    lines.push(
      `| ${ruleId} | ${s.tp} | ${s.fp} | ${s.fn} | ${formatRatio(s.tp, s.tp + s.fp)} | ${formatRatio(s.tp, s.tp + s.fn)} |`,
    );
  }
  lines.push(
    `| **Total** | **${totalTp}** | **${totalFp}** | **${totalFn}** | **${formatRatio(totalTp, totalTp + totalFp)}** | **${formatRatio(totalTp, totalTp + totalFn)}** |`,
  );
  return lines;
}

function main(): number {
  const corpora: CorpusSpec[] = [
    {
      name: "corpus/",
      authorship: "Authored alongside Selene's rules (not an independent blind benchmark).",
      cases: loadCorpusCases(),
    },
    {
      name: "corpus-starter/",
      authorship:
        "Written independently of Selene's rules (initial run scored 43/45 active cases before two rule fixes in MCP001 formal Hindi imperatives and MCP003 single-file common-tool shadowing; see DESIGN.md).",
      cases: loadStarterCases(),
    },
    {
      name: "corpus/realistic/",
      authorship:
        "Synthetic realistic configs authored alongside Selene's rules for false-positive checking.",
      cases: loadRealisticCases(),
    },
  ];

  const overall = emptyStatsMap();
  const failures: string[] = [];
  const md: string[] = [
    "# Selene Corpus Evaluation",
    "",
    "Generated locally by `pnpm eval`. Static `scan` rules evaluated: `MCP001`, `MCP003`–`MCP008` (`MCP002` rug-pull detection requires `selene pin` + `selene verify` against a lockfile and is tested in unit/CLI tests).",
    "",
  ];

  let totalCases = 0;
  let totalBenign = 0;
  let totalMalicious = 0;

  for (const corpus of corpora) {
    const stats = emptyStatsMap();
    let benignCount = 0;
    let maliciousCount = 0;

    for (const c of corpus.cases) {
      totalCases++;
      const parsed = parseConfig(readFileSync(c.filePath, "utf8"), c.filePath);
      const findings = runRules([parsed]);
      const actualSet = new Set(findings.map((f) => f.ruleId));
      const expectedSet = new Set(c.expectedRules);

      if (expectedSet.size === 0) {
        benignCount++;
        totalBenign++;
        if (findings.length > 0) {
          failures.push(
            `[${corpus.name}] benign case "${c.id}" produced unexpected finding(s): ${[...actualSet].join(", ")}`,
          );
        }
      } else {
        maliciousCount++;
        totalMalicious++;
        for (const exp of expectedSet) {
          if (!actualSet.has(exp)) {
            failures.push(`[${corpus.name}] malicious case "${c.id}" missed expected rule ${exp}`);
          }
        }
      }

      for (const ruleId of EVAL_RULE_IDS) {
        const exp = expectedSet.has(ruleId);
        const act = actualSet.has(ruleId);
        if (exp && act) {
          stats[ruleId].tp++;
          overall[ruleId].tp++;
        } else if (!exp && act) {
          stats[ruleId].fp++;
          overall[ruleId].fp++;
        } else if (exp && !act) {
          stats[ruleId].fn++;
          overall[ruleId].fn++;
        }
      }
    }

    md.push(`## ${corpus.name} (${corpus.cases.length} cases: ${maliciousCount} malicious, ${benignCount} benign)`);
    md.push("");
    md.push(`- **Authorship:** ${corpus.authorship}`);
    md.push("");
    md.push(...renderTable(stats));
    md.push("");
  }

  md.push(`## Overall (${totalCases} cases: ${totalMalicious} malicious, ${totalBenign} benign)`);
  md.push("");
  md.push(...renderTable(overall));
  md.push("");

  if (failures.length > 0) {
    md.push("## Failures");
    md.push("");
    for (const f of failures) {
      md.push(`- ${f}`);
    }
    md.push("");
  }

  process.stdout.write(`${md.join("\n")}\n`);
  if (failures.length > 0) {
    process.stderr.write(`Evaluation failed (${failures.length} issue(s)):\n${failures.join("\n")}\n`);
    return 1;
  }
  return 0;
}

process.exitCode = main();
