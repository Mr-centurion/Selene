# Selene test corpus (starter)

- benign/   -> must produce ZERO findings from every rule.
- malicious/ -> must produce the rule IDs listed in manifest.json.
- All tokens, passwords and versions are fake placeholders. Never put real secrets here.
- Config cases live at real-style paths (.mcp.json, .vscode/mcp.json) so client detection is exercised too.
- Tool-list cases are raw tools/list JSON (MCP001/MCP003).
- Cases for rules not built yet (MCP005 on Day 4, MCP002 via pin/verify on Day 5) can be ignored until then.
- Grow it: after every false positive or miss found on real configs, add a case.
