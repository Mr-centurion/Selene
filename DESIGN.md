# Selene Design Notes

## 2026-12-03 — Day 1: Repository Setup, Types, JSONC Config Parser & CLI Skeleton

### What Each Module Does
- **`src/types.ts`**: Defines the core data model used across the scanner: `Severity`, `ClientKind` (the five MCP clients plus `tools-list`), `Transport`, `ServerDef` (normalized server launch/remote config alongside `raw`), `ToolDef`, `ParsedConfig`, and `Finding` (with optional `server`, `tool`, and `location`).
- **`src/parsers.ts`**: Exports `parseConfig(text, sourcePath)`, `stripJsonc(input)`, and `ConfigParseError`. It strips JSONC comments and trailing commas, parses JSON with clear line/column error reporting, identifies the client format by file path and JSON shape (handling VS Code's `"servers"` / `mcp.servers`, Windsurf's `serverUrl`, standard `mcpServers`, and raw `tools/list` shapes `{tools:[]}`, `{result:{tools:[]}}`, or `[...]`), and normalizes each server or tool entry.
- **`src/cli.ts`**: Implements `selene scan <file> [--json]` using Node's built-in `parseArgs` and `fs.readFileSync`, printing either a readable server/tool summary or structured JSON, and returning exit code `2` on invalid input or missing files.

### Why This Approach Was Chosen Over Alternatives
- **Zero runtime dependencies**: Instead of pulling in `jsonc-parser`, `commander`, or `zod`, Day 1 uses a small character-by-character JSONC stripper and Node 22's built-in `node:util` `parseArgs`. This keeps install size tiny, avoids supply-chain exposure in a security tool, and keeps parsing deterministic.
- **State-machine JSONC stripping instead of regexes**: Regexes like `replace(/\/\/.*$/gm, "")` break URLs inside JSON strings (`"https://example.com"`), and trailing-comma regexes break strings containing `",}"`. Tracking string and escape state character by character handles both cleanly while preserving line breaks so `JSON.parse` error positions map back to accurate line/column numbers.
- **Shape-first for VS Code and `tools/list`, path + shape for `mcpServers` clients**: Claude Desktop, Claude Code, Cursor, and Windsurf all share the `"mcpServers"` top-level key. Checking `"servers"` / `"mcp.servers"` first guarantees VS Code detection even on arbitrary filenames, while combining path hints with Windsurf's `"serverUrl"` field distinguishes the remaining four without asking the user for a `--client` flag.

### Known Limitations
- **Generic `mcpServers` fallback**: If a file uses `"mcpServers"` without `"serverUrl"` and its filename gives no client hint (for example `config.json`), `parseConfig` defaults `client` to `"claude-desktop"`.
- **Line/column on JSON syntax errors**: When `JSON.parse` fails, line and column are computed from V8's `position N` message against the comment-stripped text; because block/line comments are removed while keeping newlines, line numbers match the original file, though column numbers on lines that had preceding inline comments reflect the stripped line.
- **Static config parsing only**: Day 1 only parses configs and lists servers/tools; no MCP security rules (`MCP001`–`MCP008`) or live server connections are implemented yet.
