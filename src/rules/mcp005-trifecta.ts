import type { Finding, ParsedConfig, Rule } from "../types.js";
import { CAPABILITIES, classifyConfig } from "./mcp005-capabilities.js";

function analyzeConfig(config: ParsedConfig): Finding[] {
  const legs = classifyConfig(config);
  const missing = CAPABILITIES.some((cap) => legs[cap].length === 0);
  if (missing) return [];

  const priv = legs.PRIVATE_DATA.join(", ");
  const untrusted = legs.UNTRUSTED_CONTENT.join(", ");
  const ext = legs.EXTERNAL_COMM.join(", ");

  return [
    {
      ruleId: "MCP005",
      severity: "high",
      message:
        `Lethal trifecta across this agent config: untrusted content (${untrusted}) can inject instructions ` +
        `that read private data (${priv}) and exfiltrate it externally (${ext}).`,
      location: { file: config.sourcePath },
    },
  ];
}

export const mcp005Trifecta: Rule = {
  id: "MCP005",
  title: "Lethal trifecta: untrusted content + private data + external communication",
  run(configs: ParsedConfig[]): Finding[] {
    return configs.flatMap(analyzeConfig);
  },
};
