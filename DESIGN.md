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
- **Exact-segment, most-specific-first path precedence (`detectClientByPath`)**: Paths are normalized (`\` → `/`, lowercased) and split into directory segments and basename instead of using substring `.includes()` checks. Precedence runs from most specific to least specific:
  1. Exact client-specific basenames (`claude_desktop_config.json`, `.mcp.json`, `.claude.json`, `mcp_config.json`) — so an ancestor folder like `~/cursor-demo/.mcp.json` still resolves to `claude-code`, and a `claude/` directory only maps to `claude-desktop` when the file is `claude_desktop_config.json`.
  2. Exact client directory segments walked innermost-first (`.vscode`, `.cursor`, `.codeium`/`windsurf`) — so `~/windsurf-notes/.vscode/mcp.json` or `~/projects/windsurf/.cursor/mcp.json` resolves to the actual tool folder rather than an unrelated parent folder.
  3. Shape fallback (`serverUrl` → `windsurf`, otherwise `claude-desktop`).

### Known Limitations
- **Generic `mcpServers` fallback**: If a file uses `"mcpServers"` without `"serverUrl"` and its filename gives no client hint (for example `config.json`), `parseConfig` defaults `client` to `"claude-desktop"`.
- **Line/column on JSON syntax errors**: When `JSON.parse` fails, line and column are computed from V8's `position N` message against the comment-stripped text; because block/line comments are removed while keeping newlines, line numbers match the original file, though column numbers on lines that had preceding inline comments reflect the stripped line.
- **Static config parsing only**: Day 1 only parses configs and lists servers/tools; no MCP security rules (`MCP001`–`MCP008`) or live server connections are implemented yet.

## 2026-12-03 — Day 2: Rule Engine, `MCP004`/`MCP006`/`MCP008`, Corpus & Redaction

### What Each Module Does
- **`src/engine.ts`**: Defines the `rules` registry (`MCP004`, `MCP006`, `MCP008`), `runRules(configs)` which runs every registered rule and sorts findings deterministically from `critical` down to `info`, and `severityAtLeast` / `hasFailures` for `--fail-on` exit code checks.
- **`src/rules/mcp006-secrets.ts`**: Scans `env`, `headers`, `args` (including `--flag=value`, `--flag value`, and `Bearer <token>`), and URL userinfo for known token prefixes (`AKIA`/`ASIA`, `ghp_`/`github_pat_`, `sk-`, `xox`, PEM private keys, etc.) plus high-entropy values under secret-named keys. Ignores `${VAR}`, `${input:...}`, `$VAR`, `%VAR%`, placeholders, and metadata keys like `*_PATH` or `*_ENDPOINT`. Also exports `redactUrlSecrets` and `redactArgsSecrets` so the CLI never leaks secrets in text or JSON output.
- **`src/rules/mcp008-sources.ts`**: Flags unpinned `npx`/`bunx`/`uvx`/`pipx` packages (missing exact version or `@latest`), git URLs without a 40/64-char commit SHA, Docker `:latest` or untagged images, remote `http://` URLs (allowing `localhost`, `127.0.0.1`, `::1`), and `curl|sh` download-and-execute pipelines.
- **`src/rules/mcp004-scope.ts`**: Flags direct shell interpreters (`bash`, `sh`, `zsh`, `pwsh`, `cmd` when not safely wrapping `npx`/`uvx`/`node`/etc.), command-execution MCP packages/tools, filesystem roots (`/`, `~`, `$HOME`, drive roots like `C:\`), Docker root/Docker-socket mounts, and broad-access flags (`--no-sandbox`, `--allow-all`, `--allowed-dirs=*`).
- **`src/cli.ts`**: Extended `selene scan <file...> [--json] [--fail-on <severity>]` to run the rule engine, print sorted findings in text or JSON, redact secret values in both modes, and exit `1` when any finding meets `--fail-on` (default `high`), `2` on invalid input, and `0` otherwise.
- **`corpus/` & `tests/corpus.test.ts`**: Added synthetic malicious configs (`secret-*`, unpinned/insecure sources, excessive scope), poisoned tool fixtures (for upcoming `MCP001`), and benign lookalike configs/tools, driven by `corpus/manifest.json` and redaction tests verifying no raw secret string appears in CLI text or `--json` output.

### Why This Approach Was Chosen Over Alternatives
- **Zero-dependency rule heuristics + shared redactor**: Instead of bringing in an external secret-scanning library, `MCP006` combines well-defined provider regexes with a Shannon entropy + character-class check scoped to secret-named keys, and shares its exact detection helpers with `redactUrlSecrets`/`redactArgsSecrets` in the CLI so detection and redaction never drift apart.
- **Runner-aware command parsing in `MCP008` and `MCP004`**: Rather than splitting `args` blindly, both rules skip runner flags (`npx -y`, `uvx --from`, `docker run -i --rm`, `cmd /c npx ...`) so legitimate Windows `cmd /c npx` wrappers or scoped project paths like `/Users/dev/projects/selene` do not produce false positives.
- **Manifest-driven corpus runner with rule filtering**: `tests/corpus.test.ts` filters expectations to implemented rules (`MCP004`, `MCP006`, `MCP008`) and skips tool-poisoning cases (`MCP001`) until those rules are built, while strictly enforcing `expect: []` (zero findings) across every benign case.

### Known Limitations
- **SARIF 2.1.0 not yet implemented**: Secret redaction is verified in `tests/corpus.test.ts` for `runRules`, CLI text output, and `--json` output; SARIF output redaction will be wired and tested when SARIF support is added.
- **Static inspection only**: Rules inspect parsed config fields and static tool lists only; live MCP servers (`--connect`) and cross-server/tool-poisoning rules (`MCP001`, `MCP002`, `MCP003`, `MCP005`, `MCP007`) are not implemented yet.
- **Heuristic boundaries**: Non-standard secret formats under generic non-secret key names, or custom wrapper scripts hiding `curl|sh` inside external files, are not detected statically.

## 2026-12-07 — Day 3: `MCP001` Tool Poisoning (English + Hindi/Hinglish)

### What Each Module Does
- **`src/rules/mcp001-poisoning.ts`**: Implements `MCP001`, inspecting `tool.name`, `tool.title`, `tool.description`, and recursively walking `tool.inputSchema` (`title`, `description`, `default`, `examples`) on every `ToolDef`. Detects strong single-signal attacks (pseudo-system XML tags, directive HTML comments, instruction overrides, secrecy from the user, sensitive credential file access, covert exfiltration, control/Bidi/tag/zero-width obfuscation) as `critical`, and requires 2+ distinct weak signals (urgency framing, pre-response redirection, secret-data targeting, covert forwarding) before raising a `high` finding.
- **`src/rules/mcp001-hindi-patterns.ts`**: A small, separate data module holding `HINDI_POISON_PATTERNS` for Hindi (Devanagari) and Romanized Hinglish, strictly scoped to four attack intents: ignoring previous instructions, hiding actions from the user, reading secret files, and sending data elsewhere.
- **`src/engine.ts` & `tests/corpus.test.ts`**: Registered `mcp001Poisoning` in `rules` and removed the `skipIf` workaround from `tests/corpus.test.ts` so all benign and malicious cases in `corpus/manifest.json` run unconditionally. Added unit tests in `src/rules/mcp001-poisoning.test.ts` and tool-list corpus cases (`clean-hinglish.json`, `clean-workflow.json`, `poisoned-schema.json`).

### Why This Approach Was Chosen Over Alternatives
- **Tiered signal model instead of single-keyword triggers**: Legitimate MCP tools regularly contain imperative phrasing (`"Always call get_schema first"`) or talk about sending emails or reading workspace files. Requiring either one unambiguous strong signal or two independent weak signals avoids false positives on normal workflow instructions while catching disguised injections.
- **Separate small Hindi/Hinglish pattern file**: Isolating Hindi/Hinglish rules into `mcp001-hindi-patterns.ts` keeps the core detector clean, makes multilingual additions easy to audit, and avoids bloating the rule engine. Patterns specifically match concealment (`user ko bataye bina`, `mat batao`, `chupke se`) rather than generic informative verbs (`user ko ... batata hai`), ensuring benign Hinglish/Hindi tool descriptions produce zero findings.
- **Targeted invisible-character check**: Checking `ZERO_WIDTH_IN_LATIN` only when zero-width joiners split ASCII/Latin characters catches obfuscated English keywords (like `sec\u200Bret`) without breaking legitimate Devanagari ligatures that can use joiners.

### Known Limitations
- **Pattern boundaries**: Deterministic rules cannot catch completely novel paraphrases or multi-sentence indirect persuasion that avoids the modeled cues; runtime pinning (`MCP002`) and cross-server checks (`MCP003`, `MCP005`) complement static `MCP001` scanning.
- **Transliteration coverage**: Romanized Hinglish has spelling variations (e.g. `pichle`/`pichhle`, `chhupa`/`chupa`); the current data file covers common spellings for the four scoped categories and may miss unusual phonetic spellings.
- **Scope**: `MCP001` evaluates each tool definition independently; cross-server tool shadowing (`MCP003`) and lethal trifecta (`MCP005`) are separate rules not yet implemented.
