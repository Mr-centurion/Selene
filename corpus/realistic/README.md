# Realistic Synthetic MCP Corpus

> **SYNTHETIC DATA NOTICE**: Every configuration file in `corpus/realistic/` is **SYNTHETIC**, authored solely for testing and false-positive tuning of Selene. Any tokens, passwords, paths, or endpoints use placeholder syntax (`${VAR}`, `${input:...}`, `example`, `dev`) and do not come from real user environments.
>
> `--connect` (live stdio server probing) is intentionally **not** implemented and remains roadmap-only.

## Pre-scan Expected Findings vs Actual Scan Results

Observed by running `node dist/cli.js scan <file> --format json` across all 10 synthetic configs: **all 10 matched pre-scan expectations cleanly (0 unexpected differences, 0 rule tightenings required)**.

| # | File | Style & Pinning | Expected (pre-scan) | Actual Scan Result | Diff |
|---|------|-----------------|---------------------|--------------------|------|
| 01 | `01-filesystem.json` | Claude Desktop, pinned `@modelcontextprotocol/server-filesystem@0.6.2` | Clean (`0` findings) | Clean (`0` findings, score `0`, `none`) | Match |
| 02 | `02-github.json` | Claude Code `.mcp.json`, unpinned `@modelcontextprotocol/server-github@latest` | `MCP008` (unpinned `@latest` package) | `MCP008` (`high`, `args[1]`, score `30`) | Match |
| 03 | `03-playwright.json` | Cursor, pinned `@playwright/mcp@0.0.20` | Clean (`0` findings) | Clean (`0` findings, score `0`, `none`) | Match |
| 04 | `04-postgres.json` | Claude/Windsurf, pinned `@modelcontextprotocol/server-postgres@0.6.2` with `postgresql://postgres:${PGPASSWORD}@localhost:5432/app` | Clean (`0` findings — `${PGPASSWORD}` is an env placeholder) | Clean (`0` findings, score `0`, `none`) | Match |
| 05 | `05-slack.json` | Claude Desktop, pinned `@modelcontextprotocol/server-slack@0.6.2` | Clean (`0` findings) | Clean (`0` findings, score `0`, `none`) | Match |
| 06 | `06-brave-search.json` | Claude Desktop, unpinned `@modelcontextprotocol/server-brave-search` (no version) | `MCP008` (unpinned npx package) | `MCP008` (`high`, `args[1]`, score `30`) | Match |
| 07 | `07-remote-https.json` | Remote HTTPS streamable HTTP (`https://mcp.linear.app/mcp`) + `Bearer ${LINEAR_API_KEY}` | Clean (`0` findings) | Clean (`0` findings, score `0`, `none`) | Match |
| 08 | `08-docker-sqlite.json` | Docker stdio container, pinned `ghcr.io/example/mcp-sqlite:1.2.3` | Clean (`0` findings) | Clean (`0` findings, score `0`, `none`) | Match |
| 09 | `09-vscode-inputs/.vscode/mcp.json` | VS Code JSONC (`"servers"` + `"inputs"` + `${input:context7_api_key}`), pinned `@upstash/context7-mcp@1.0.6` | Clean (`0` findings) | Clean (`0` findings, score `0`, `none`) | Match |
| 10 | `10-mixed-multi-server.json` | Mixed multi-server: pinned `filesystem@0.6.2`, unpinned `uvx mcp-server-fetch`, pinned `@upstash/context7-mcp@1.0.6` | `MCP008` only (unpinned `uvx mcp-server-fetch`); no `MCP005` | `MCP008` (`high`, `fetch` at `args[0]`, score `30`); no `MCP005` | Match |
