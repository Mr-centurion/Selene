# Selene — Project Rules & Architecture Guide

## Product
- **CLI**: `selene scan`, `selene pin`, `selene verify`.
- **Supported inputs**: MCP configs for Claude Desktop, Claude Code (`.mcp.json`), Cursor, VS Code (`.vscode/mcp.json`, `"servers"` key, JSONC), and Windsurf, plus raw `tools/list` JSON.
- **Execution model**: Fully local and deterministic — no LLM calls, no network calls, no telemetry.
- **Rules**:
  - `MCP001`: Tool poisoning (including Hindi/Hinglish poisoning detection)
  - `MCP002`: Rug pulls (via lockfile)
  - `MCP003`: Tool shadowing
  - `MCP004`: Excessive scope
  - `MCP005`: "Lethal trifecta" across all servers of one agent
  - `MCP006`: Plaintext secrets
  - `MCP007`: Known-bad packages
  - `MCP008`: Unpinned / insecure sources
- **Outputs & distribution**: Text, JSON, and SARIF 2.1.0; ships a GitHub Action.

## Stack & Engineering Rules
- **Stack**: TypeScript (`strict`), Node `>= 22`, `pnpm`, `Vitest`, `tsup`. Minimal runtime dependencies (prefer zero).
- **Original implementation**: Rule categories are inspired by other MCP scanners (such as Hecate), but do **not** look at, copy, or adapt any other scanner's source code, text, or branding.
- **Rule structure & quality bar**: Every rule = one file + fixtures (malicious and benign) + tests. A rule is done only when its tests pass and it produces zero false positives on the benign set.
- **Secret handling**: Never print secret values; report only secret type and location, redacted.
- **Scope discipline**: No scope additions without asking the user first.
- **Out of scope**: Hosted cloud, accounts, waitlist backend, video.

## Standing End-of-Day Routine
1. Run the full test suite and the build.
2. Add a dated entry to `DESIGN.md`: explain what each module does, why the chosen approach was picked over alternatives, and known limitations in plain language (as if explaining to an interviewer).
3. Make a `git commit` with a clear message.
