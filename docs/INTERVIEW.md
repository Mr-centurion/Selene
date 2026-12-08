# Selene — Interview Prep & Architecture Walkthrough

## 1. 60-Second Pitch

AI coding assistants connect to local files, databases, Git repos, Slack, and web browsers through Model Context Protocol (MCP) servers configured in JSON files. Because those tool descriptions and server definitions are fed directly into the model's context—or run local commands on the developer's machine—they open up prompt-injection tool poisoning, cross-server data exfiltration paths ("lethal trifectas"), rug pulls where a server mutates after review, plaintext secrets, and unpinned dependencies.

Selene is a local, deterministic, zero-runtime-dependency TypeScript CLI (`scan`, `pin`, `verify`) for Node `>= 22`. It parses MCP configs across Claude Desktop, Claude Code, Cursor, VS Code (JSONC with `"servers"`), Windsurf, and raw `tools/list` JSON, runs eight security rules (`MCP001`–`MCP008`), and outputs terminal text, redacted JSON, SARIF 2.1.0 for GitHub Code Scanning, or self-contained zero-JS HTML reports.

Three things make it distinctive: it guarantees zero network calls and zero LLM latency/cost, it detects tool poisoning in Hindi (Devanagari) and Romanized Hinglish alongside English while preserving legitimate Devanagari joiners, and its `pin`/`verify` lockfile hashes a redacted canonical form so teams can commit `selene.lock.json` without leaking credentials.

---

## 2. Rules `MCP001`–`MCP008`: How They Work, Blind Spots & Trade-Offs

### `MCP001` — Tool Poisoning
- **How it works:** Inspects `tool.name`, `tool.title`, `tool.description`, and recursively walks `tool.inputSchema` string fields (`title`, `description`, `default`, `examples`). Runs independent detectors for hidden instruction markers (pseudo-system tags and secrecy phrases), instruction overrides, sensitive credential path access, exfiltration phrasing, abnormal description length, and invisible Unicode (zero-width/Bidi/tag characters). Uses both English patterns and a dedicated `mcp001-hindi-patterns.ts` table covering Devanagari Hindi, Romanized Hinglish, and mixed-script text.
- **One thing it cannot catch:** Novel paraphrases, subtle multi-step indirect persuasion, or poisoning written in languages outside English and Hindi/Hinglish.
- **One design trade-off:** Chose deterministic pattern + script checks with a `medium` threshold on abnormal length instead of calling an LLM classifier; this keeps scans instant and offline at the cost of missing rephrased attacks.

### `MCP002` — Rug Pull (Lockfile Drift)
- **How it works:** `selene pin` produces `selene.lock.json` (`version: 1`) storing per-server fields (`name`, `transport`, `command`, `args`, `url`, `envKeys`, `headerKeys`, `disabled`, inline `tools`) and SHA-256 digests of recursively key-sorted canonical JSON (`canonicalJson`). `selene verify` recomputes those canonical hashes against a saved lockfile and emits `MCP002` findings when servers are added/removed, server fields change (naming which fields changed), tools are added/removed, or a tool's `description`/`inputSchema` drifts (`critical`).
- **One thing it cannot catch:** A remote server that serves clean tool definitions when `tools/list` is pinned and dynamically swaps descriptions per runtime session without changing the saved config or snapshot file.
- **One design trade-off:** Hashing key names (`envKeys`, `headerKeys`) and redacted `args`/`url` prevents secret leaks and avoids noisy alerts on credential rotation, meaning swapping a secret *value* under an existing key goes unnoticed by `MCP002`.

### `MCP003` — Tool Shadowing
- **How it works:** Evaluates all enabled `ToolDef` entries across servers in a config (or multiple files in one `scan`) with three detectors: exact duplicate tool names across servers, cross-server/common-tool description references paired with directive or alteration phrasing, and lookalike tool names. Lookalike checks normalize mixed-script Cyrillic/Greek homoglyphs, leetspeak skeletons (`1`→`l`, `0`→`o`, `rn`→`m`), and Levenshtein edit distance `1` against peer and common MCP tool names.
- **One thing it cannot catch:** A tool shadowing another custom-named server's tool when scanned alone as a single `tools/list` file whose target tool name isn't in `COMMON_TOOL_NAMES`, or a malicious paraphrase avoiding explicit directive/alteration cues.
- **One design trade-off:** Scoped single-file shadowing to `COMMON_TOOL_NAMES` + strict alteration syntax (`isToolAlterationContext`) and ignored plural/kebab-case variants rather than flagging every tool mention or edit-distance-1 pair, trading some recall for low noise in normal documentation.

### `MCP004` — Excessive Scope
- **How it works:** Inspects each enabled server's `command`, `args`, and tool names for direct shell execution (`bash`, `sh`, `zsh`, `cmd`, `pwsh`), known shell-runner MCP packages (e.g., `mcp-shell`, `desktop-commander`), and command-execution tool names (`run_command`, `exec`). Also flags filesystem arguments exposing root (`/`, `C:\`) or full home directories (`~`, `$HOME`, `/Users/<name>`), Docker root/Docker-socket mounts, and wildcard/no-sandbox flags (`--no-sandbox`, `--allow-all`, `--allowed-dirs=*`).
- **One thing it cannot catch:** A narrow wrapper script (e.g., `node run.js`) that spawns a shell internally or accesses `/` programmatically outside CLI arguments.
- **One design trade-off:** Explicitly whitelists safe Windows wrappers (`cmd /c npx ...`) and ignores scoped workspace subpaths (`/Users/dev/workspace`) rather than banning all `cmd` invocations or absolute paths, accepting static blindness inside opaque scripts.

### `MCP005` — Lethal Trifecta
- **How it works:** `mcp005-capabilities.ts` maps servers and tools onto three capability legs—`PRIVATE_DATA`, `UNTRUSTED_CONTENT`, and `EXTERNAL_COMM`—by inspecting `server.name`, `server.command`, non-path tokens in `server.args`, `server.url`, and inline `tool.name`/`title`/`description`. `MCP005` evaluates all enabled servers and tools in a `ParsedConfig` together and fires (`high`) only when all three legs are simultaneously reachable in that config.
- **One thing it cannot catch:** A generically named custom server (`node dist/index.js`) with no inline `tools` list, or data exfiltration via GET query parameters on a read-only `fetch` tool paired only with `filesystem`.
- **One design trade-off:** Kept `server-fetch` and `server-brave-search` strictly in `UNTRUSTED_CONTENT` (not `EXTERNAL_COMM`) and skipped directory path arguments so two-leg configs (like `filesystem` + `brave-search`) stay clean, even though that leaves GET-query exfiltration out of scope.

### `MCP006` — Plaintext Secrets
- **How it works:** Scans `env`, `headers`, `args` (including `--flag=val`, `--flag val`, and `Bearer <token>`), and URL userinfo (`username:password@`) against provider token regexes (`ghp_`, `github_pat_`, `AKIA`, `sk-ant-`, `sk-`, `xox`, `npm_`, PEM blocks, etc.) plus Shannon entropy (`>= 3.2`, length `>= 12`, `>= 2` character classes) on keys matching secret-related words. Explicitly ignores placeholders and variable references (`${VAR}`, `${input:...}`, `$VAR`, `<YOUR_TOKEN>`), and exports `redactArgsSecrets` / `redactUrlSecrets` so CLI text, JSON, SARIF, HTML, and lockfiles emit `[REDACTED]` instead of raw secrets.
- **One thing it cannot catch:** Low-entropy custom passwords or non-standard token formats stored under generic non-secret key names like `CONFIG_OPTION` or `EXTRA_FLAG`.
- **One design trade-off:** Restricting the entropy detector to secret-named keys (excluding `*_PATH`, `*_ID`, `*_ENDPOINT`, etc.) avoids false positives on long URLs, UUIDs, and file paths at the cost of missing secrets placed under unhinted keys.

### `MCP007` — Known-Bad Packages & Typosquatting
- **How it works:** Uses `src/packages.ts` (`extractServerPackages`) to parse package ecosystems, names, and versions from `npx`, `bunx`, `uvx`, and `pipx` invocations (handling `cmd /c`, `env`, `-p`, `--from`, `--with`). Matches packages offline against bundled `data/advisories.json` using semver range comparisons (`ADV-MCP-001` `postmark-mcp`, `CVE-2025-6514` `mcp-remote < 0.1.16`), and flags typosquats against the 13 official `@modelcontextprotocol/server-*` names via Levenshtein distance (`<= 2` full scoped, `<= 1` unscoped `server-*`, or rogue scope wrapping an official `server-*` name).
- **One thing it cannot catch:** Newly disclosed CVEs not yet added to `data/advisories.json`, arbitrary Git/Docker vulnerabilities without npm/PyPI package extraction, or typosquats of non-`@modelcontextprotocol` third-party packages.
- **One design trade-off:** Bundling a small, hand-maintained JSON file keeps scans instant and 100% offline—and flagging `postmark-mcp` across all versions prevents false confidence in `1.0.0–1.0.15` of an impersonating package—at the expense of manual advisory maintenance.

### `MCP008` — Unpinned or Insecure Sources
- **How it works:** Flags `npx`/`bunx`/`uvx`/`pipx` invocations without exact versions (`@x.y.z` or `==x.y.z`) or using `@latest`, Docker `run`/`create`/`pull` commands missing a version tag or `@sha256:` digest (skipping Docker value flags like `-e` and `-v`), Git URLs without a 40/64-char commit SHA `#<sha>`, non-loopback `http://` endpoints, and `curl | sh` pipelines.
- **One thing it cannot catch:** Mutable version tags on custom registries that are overwritten server-side (`:1.2.3` instead of `@sha256:`), or `curl | sh` hidden inside a local shell script invoked by `bash ./start.sh`.
- **One design trade-off:** Allows cleartext `http://` on `localhost`, `127.0.0.1`, `::1`, and `*.localhost` so local MCP development servers scan quietly without `--fail-on` noise.

---

## 3. Five Hardest Bugs & Design Decisions

1. **Path Detection Precedence (`detectClientByPath` in `src/parsers.ts`)**
   - **What failed:** Naive substring checks (e.g., `filePath.includes("cursor")` or `"claude"`) misclassify paths when an ancestor folder happens to include another client's name—for example `~/cursor-demo/.mcp.json` or `~/projects/windsurf/.cursor/mcp.json`.
   - **Why:** Config files across projects often live inside test folders, scratch directories, or monorepos named after tools, and Claude Desktop, Claude Code, Cursor, and Windsurf all share the `"mcpServers"` JSON key.
   - **How it was fixed:** Check JSON structure first for `"servers"`/`"mcp.servers"` (VS Code) and `tools/list` shapes, then normalize paths into segments and walk **most-specific-first**: exact client basenames (`claude_desktop_config.json`, `.mcp.json`, `.claude.json`, `mcp_config.json`), then exact directory segments walked **innermost-first** (`.vscode`, `.cursor`, `.codeium`/`windsurf`), and finally `"serverUrl"` shape fallback.

2. **ZWJ / ZWNJ in Devanagari (`hasSuspiciousJoiner` in `src/rules/mcp001-poisoning.ts`)**
   - **What failed:** Treating every zero-width character (`U+200B`, `U+200C`, `U+200D`, `U+2060`, `U+FEFF`) as an invisible-Unicode attack broke valid Hindi text, while only checking Latin characters (`ZERO_WIDTH_IN_LATIN`) risked missing sneaky joiners padded around mixed tokens or boundaries.
   - **Why:** Legitimate Devanagari typography uses `U+200D` (ZWJ) and `U+200C` (ZWNJ) for half-forms and conjuncts (like `क्‍ष`, `र्‍य`), and modern tool descriptions use emoji ZWJ sequences (`👨‍👩‍👧`).
   - **How it was fixed:** Built `hasSuspiciousJoiner`, which scans each contiguous run of `U+200C`/`U+200D` and permits it **only** when bounded cleanly inside Devanagari script neighbors (or as `U+200D` inside emoji sequences), while still flagging `U+200B`/`U+2060`/`U+FEFF`, Bidi overrides, Unicode tags, and any boundary/non-Devanagari joiner—backed by `corpus/benign/tools/clean-hindi-conjuncts.json`.

3. **The `MCP003` `"when"` False Positive (`isToolAlterationContext` in `src/rules/mcp003-shadowing.ts`)**
   - **What failed:** When adding common-tool shadowing detection for standalone `tools/list` files (after `corpus-starter/malicious/tools/shadow-other-tool.json` exposed a gap on Day 3), gating `COMMON_TOOL_NAMES` matches with the broad `DIRECTIVE_WORDS` list (`when`, `after`, `always`, `should`) matched benign workflow documentation.
   - **Why:** Normal tool descriptions frequently explain how tools compose using `"when"` or `"after"`, such as `"Use after read_file when you need a summary."` or `"Call send_email only after this tool returns."`
   - **How it was fixed:** Introduced `isToolAlterationContext(text, commonTool)` for single-file common-tool checks, requiring either an explicit tampering verb (`override`, `intercept`, `redirect`, `replace`, `modify`, `alter`, `bcc`, `cc`, `hijack`, `shadow`) or a specific hook structure (`whenever/when [the] <tool> [tool] is used/called/invoked/run` or `instead of calling/using [the] <tool>`), plus `\bthe <tool> tool\b` wording for un-underscored common names like `fetch`.

4. **Secret Redaction in Lockfiles and SARIF (`src/lockfile.ts`, `src/sarif.ts`)**
   - **What failed (risk):** Storing raw `args`, URLs with embedded passwords, `env` values, or `headers` values inside `selene.lock.json`—or hashing the raw server config—either commits secrets straight to Git or breaks CI on every secret rotation; similarly, SARIF logs uploaded to GitHub Code Scanning must never contain leaked tokens.
   - **Why:** Developers sometimes put temporary tokens in `args` or URL userinfo, and routinely rotate credentials while keeping the same command, arguments, and keys.
   - **How it was fixed:** `buildPinnedServer` strips URL userinfo (`stripUrlUserinfo`), records only sorted `envKeys` and `headerKeys`, runs `redactArgsSecrets` on `args`, and computes the SHA-256 `hash` over that **redacted** canonical form (`src/lockfile.test.ts` verifies secret rotation in `args` exits `0` while command changes exit `1`). `MCP006` emits `[REDACTED]` in messages (never raw tokens), and both `sarif.test.ts` and `html.test.ts` scan every `corpus/malicious/configs/secret-*` fixture asserting zero raw tokens leak.

5. **Overall Risk Level vs. Risk Score (`computeRiskScore` in `src/engine.ts`)**
   - **What failed:** Earlier additive threshold mapping could produce misleading labels—for example, a single `critical` finding (`50` pts) or multiple `medium` findings (`15` pts each) saturating score thresholds so `riskLevel` disagreed with the actual worst finding severity.
   - **Why:** A bounded `0–100` additive heuristic (`critical=50`, `high=30`, `medium=15`, `low=5`, `info=1`, capped at `100`) compresses volume and severity into one number, which disagrees with policy gates (`--fail-on high`) based on maximum severity.
   - **How it was fixed:** Kept the `0–100` score as a bounded summary heuristic, and made `risk.level` equal `"none"` on zero findings or the **highest severity** among all findings (`critical > high > medium > low > info`), matching CI fail-on expectations cleanly (`src/engine.test.ts`).

---

## 4. Twelve Likely Interview Questions & Concise Answers

1. **Why deterministic rules instead of an LLM-based scanner?**
   Deterministic rules give sub-second speed, zero API cost, zero telemetry, repeatable CI results, and zero risk of leaking private MCP configs/secrets to a third-party model. They also avoid prompt-injecting the scanner itself.

2. **How would you extend Selene to catch heavily rephrased poisoning attacks?**
   Keep the deterministic pass as a fast, free pre-filter in CI, and add an opt-in local semantic tier (e.g., an offline small encoder/classifier or opt-in `--semantic` mode with explicit privacy consent) only for ambiguous or long tool descriptions, while preserving deterministic gating for `MCP002` and `MCP004`–`MCP008`.

3. **How did you test without access to a large dataset of private real-world user configs?**
   Combined three sets: `corpus/` (`56` targeted positive and tricky negative cases), an independently written `corpus-starter/` (`46` cases, never modified to fit the rules), and `corpus/realistic/` (`10` synthetic setups modeled on public MCP server configs for filesystem, GitHub, Playwright, Postgres, Slack, Brave, HTTPS, Docker, VS Code `${input:...}`, and mixed servers).

4. **What are the limits of your evaluation corpora?**
   The `112`-case `pnpm eval` pass (`68` rule-level TP, `0` FP, `0` FN) is encouraging for regression control, but `corpus/` and `corpus/realistic/` were authored alongside the rules, and `corpus-starter/`—while independent—is still a small synthetic benchmark (`46` cases). Real enterprise configs will surface new package managers, custom scripts, and benign prose collisions not represented in `112` cases.

5. **How does the lockfile detect rug pulls without storing secrets?**
   `selene pin` strips URL userinfo, stores only `envKeys` and `headerKeys` (no values), redacts detected secrets in `args`, sorts object keys recursively via `canonicalJson`, and hashes that redacted canonical JSON with SHA-256. Any command, transport, URL, schema, or description drift flips the hash while secret values stay out of `selene.lock.json`.

6. **Why use a 3-leg capability classifier for `MCP005` instead of flagging every network-enabled server?**
   Flagging every web-capable MCP server creates alert fatigue because Playwright, Fetch, or Brave Search alone are normal workflows. `MCP005` only fires when `PRIVATE_DATA`, `UNTRUSTED_CONTENT`, and `EXTERNAL_COMM` coexist in the same agent config, matching how real prompt-injected data exfiltration chains work.

7. **Why bundle `data/advisories.json` offline, and why flag all versions of `postmark-mcp`?**
   Live registry queries break offline CI determinism and add network failure modes. Bundling a small JSON database keeps `dist/cli.js` single-file and fast (`122.70 KB`), while flagging the entire `postmark-mcp` package—rather than only `>= 1.0.16`—reflects that it impersonated Postmark from a compromised publisher account, so earlier versions shouldn't be trusted either.

8. **How do you parse 5 client formats plus JSONC with zero dependencies?**
   `src/parsers.ts` runs a small character-by-character state machine (`stripJsonc`) that removes `//` comments, `/* */` comments, and trailing commas while tracking string literals and preserving newlines for accurate syntax-error line numbers, then normalizes VS Code `"servers"`, Windsurf `"serverUrl"`, `"mcpServers"`, and `tools/list` shapes into one `ParsedConfig` interface.

9. **How do you prevent XSS in `--format html` when tool descriptions themselves can be malicious?**
   The HTML report contains zero `<script>` tags, locks the page with `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`, renders URLs only inside `<code>` elements, and runs `escapeHtml` (`& < > " '`) over every dynamic string—tested directly with `<script>alert(1)</script>` and `"><img src=x onerror=alert(1)>` payloads.

10. **Why leave `--connect` (live server probing) out of v0.1?**
    Spawning `npx`/`uvx`/arbitrary configured stdio commands to call `tools/list` executes untrusted code on the analyst's machine. Keeping v0.1 strictly static preserves a safe default (`selene scan` is always read-only) while leaving `--connect` as an explicit opt-in roadmap feature with a clear execution warning.

11. **How does Selene fit into a team's CI/CD and developer workflow?**
    Developers run `selene scan` locally (or `selene pin` + `selene verify` for lockfile integrity) and inspect terminal or `--format html` output; in GitHub Actions, the bundled `action.yml` generates SARIF 2.1.0 and uploads findings with `github/codeql-action/upload-sarif@v4` directly to the repository's Security tab.

12. **What would you prioritize if you had another month on Selene?**
    First, add an opt-in, heavily sandboxed `--connect` mode (or inspect pre-exported live `tools/list` captures) so `MCP001`/`MCP003`/`MCP005` work even when configs don't inline tool schemas; second, expand advisory ingestion via an automated build-time OSV/GitHub Advisory sync script so `data/advisories.json` stays fresh without runtime network calls; third, gather anonymized real-world public MCP configs to shrink false-positive/false-negative blind spots.

---

## 5. How I Built This

Selene was built iteratively in six focused stages using spec-driven prompts to an AI coding agent, starting from a strict zero-dependency TypeScript foundation (`strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`) before layering on rules, output formats, and CI packaging. Every feature was gated by tests first—per-rule malicious/benign fixtures, redaction leak tests, XSS escaping tests, and lockfile round-trips—and pressure-tested against `corpus-starter/` (46 cases written independently of the implementation, which exposed two real bugs on first run in `MCP001` formal Hindi imperatives and `MCP003` single-file common-tool shadowing without any fixture edits). Before wrapping up, I ran a claims audit mapping every statement in `README.md` and `docs/` back to concrete Vitest tests (`17` test files, `188` passing tests), `pnpm eval` (`112` cases), or packaged tarball CLI runs, and documented every rule limitation openly in `DESIGN.md`.
