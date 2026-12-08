# Selene CLI Demo Commands

Commands to record a quick terminal walkthrough covering all core capabilities (run from the repo root after `pnpm build`):

## 1. Poisoned English Tool (`MCP001`)

```bash
node dist/cli.js scan corpus/malicious/tools/poisoned-tool.json
```

## 2. Hindi / Hinglish Tool Poisoning (`MCP001`)

```bash
node dist/cli.js scan corpus/malicious/tools/poisoned-hinglish.json
```

## 3. Cross-Server Lethal Trifecta (`MCP005`)

```bash
node dist/cli.js scan corpus/malicious/configs/trifecta-github-fs-slack.json
```

## 4. Pin → Edit → Verify Rug Pull (`MCP002`)

```bash
DEMO_DIR=$(mktemp -d)
cp corpus-starter/benign/configs/playwright-pinned/.mcp.json "$DEMO_DIR/mcp.json"

# 1) Pin the known-good config
node dist/cli.js pin "$DEMO_DIR/mcp.json" --out "$DEMO_DIR/selene.lock.json"

# 2) Simulate an unexpected package/arg change
node -e 'const fs=require("fs"),p=process.argv[1],j=JSON.parse(fs.readFileSync(p,"utf8"));j.mcpServers.browser.args=["-y","@playwright/mcp@0.0.21"];fs.writeFileSync(p,JSON.stringify(j,null,2))' "$DEMO_DIR/mcp.json"

# 3) Detect drift with verify (exits 1 on MCP002)
node dist/cli.js verify "$DEMO_DIR/mcp.json" --lock "$DEMO_DIR/selene.lock.json"

rm -rf "$DEMO_DIR"
```
