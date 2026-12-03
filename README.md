# Selene

Local, deterministic security scanner for Model Context Protocol (MCP) configurations and tool definitions.

> Work in progress. See [DESIGN.md](DESIGN.md) for architecture notes.

## Usage

```bash
pnpm install
pnpm build
node dist/cli.js scan fixtures/claude-desktop/claude_desktop_config.json
```

## Test Corpus

`corpus/` contains intentionally fake secrets for testing. No real credentials are stored in this repository.

## License

Apache-2.0 — see [LICENSE](LICENSE).
