# Selene

Local, deterministic security scanner for Model Context Protocol (MCP) configurations and tool definitions. No LLM calls, no network calls, no telemetry.

See [DESIGN.md](DESIGN.md) for architecture notes and rule limitations.

## Usage

```bash
pnpm install
pnpm build

node dist/cli.js scan fixtures/cursor/.cursor/mcp.json
node dist/cli.js scan fixtures/vscode/.vscode/mcp.json --format sarif > selene.sarif
node dist/cli.js scan fixtures/cursor/.cursor/mcp.json --format html --out selene-report.html
node dist/cli.js pin fixtures/cursor/.cursor/mcp.json --out selene.lock.json
node dist/cli.js verify fixtures/cursor/.cursor/mcp.json --lock selene.lock.json --format html --out verify-report.html
```

## Sample HTML Reports

Self-contained HTML reports (`--format html`, light/dark CSS via `prefers-color-scheme`, zero scripts or network calls):

- [Lethal Trifecta Report](docs/samples/trifecta-report.html) (`corpus/malicious/configs/trifecta-github-fs-slack.json`)
- [Hinglish Tool Poisoning Report](docs/samples/hinglish-poisoning-report.html) (`corpus/malicious/tools/poisoned-hinglish.json`)
- [Clean Config Report](docs/samples/clean-report.html) (`corpus/benign/configs/local-http-and-pinned.json`)

## GitHub Action

Selene ships a composite GitHub Action ([action.yml](action.yml)) and example workflow ([.github/workflows/selene-scan.yml](.github/workflows/selene-scan.yml)).

### Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `target` | Yes | — | Path(s) to MCP config or `tools/list` JSON file(s) to scan |
| `fail-on` | No | `high` | Minimum finding severity that fails the step (`critical`, `high`, `medium`, `low`, `info`) |
| `sarif-file` | No | `selene.sarif` | Output path for the SARIF 2.1.0 report |
| `node-version` | No | `22` | Node.js version (`>= 22`) |

### Outputs

| Output | Description |
|---|---|
| `sarif-file` | Path to the generated SARIF 2.1.0 report |

## Test Corpus

`corpus/` contains intentionally fake secrets for testing. No real credentials are stored in this repository.

## License

Apache-2.0 — see [LICENSE](LICENSE).
