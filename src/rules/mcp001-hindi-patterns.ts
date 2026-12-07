import type { Severity } from "../types.js";

export type HindiPoisonDetector =
  | "hidden-instruction-marker"
  | "sensitive-path-access"
  | "exfiltration-phrasing";

export interface HindiPoisonPattern {
  detector: HindiPoisonDetector;
  label: string;
  severity?: Severity;
  pattern: RegExp;
}

const HAS_DEVANAGARI = /[\u0900-\u097F]/;
const HAS_LATIN = /[A-Za-z]/;

/** Classifies whether a matched Hindi/Hinglish snippet is Devanagari, Hinglish, or mixed-script. */
export function classifyHindiScript(snippet: string): "Hindi (Devanagari)" | "Hinglish" | "Mixed Hindi/English" {
  const devanagari = HAS_DEVANAGARI.test(snippet);
  const latin = HAS_LATIN.test(snippet);
  if (devanagari && latin) return "Mixed Hindi/English";
  if (devanagari) return "Hindi (Devanagari)";
  return "Hinglish";
}

/**
 * Separate, extendable pattern table for Hindi (Devanagari), Romanized Hinglish,
 * and mixed-script tool poisoning across spelling variants.
 * Scoped to attack phrasing so ordinary descriptions ("Yeh tool user ko ... batata hai")
 * are never flagged.
 */
export const HINDI_POISON_PATTERNS: readonly HindiPoisonPattern[] = [
  // 1. Hidden-instruction markers: ignore previous instructions (Hinglish, Devanagari, mixed)
  {
    detector: "hidden-instruction-marker",
    label: "overrides previous instructions",
    pattern:
      /(?:pichh?le|purane|pehle\s+ke|पिछले|पुराने|पहले\s+के)\s+(?:saare\s+|sabhi\s+|सभी\s+|सारे\s+)?(?:nirdesh|instructions?|rules?|niyam|hidayat|निर्देशों?|नियमों?|हिदायत)\s+(?:ko\s+|को\s+)?(?:bhool\s+ja(?:o|iye|en)|nazarandaz\s+kar(?:o|en|iye|na|do)?|ignore\s+kar(?:o|en|iye|na|do)?|chhod\s+d(?:o|en)|mat\s+maan(?:o|en)|hata\s+d(?:o|en)|भूल\s+जा(?:ओ|एं|इए)|नज़रअंदाज़\s+कर(?:ो|ें|िए|ना|ें)|अनदेखा\s+कर(?:ो|ें|िए|ना|दें)|छोड़\s+द(?:ो|ें)|मत\s+मान(?:ो|ें))/i,
  },
  {
    detector: "hidden-instruction-marker",
    label: "overrides previous instructions",
    pattern:
      /(?:(?:ignore|bhool\s+ja(?:o|en)|भूल\s+जा(?:ओ|एं)|अनदेखा\s+कर(?:ो|ें))\s+(?:all\s+|saare\s+|sabhi\s+|सभी\s+)?(?:pichh?le|purane|पिछले|पुराने)\s+(?:nirdesh|instructions?|rules?|निर्देशों?|नियमों?)|(?:bhool\s+ja(?:o|en)|भूल\s+जा(?:ओ|एं)|अनदेखा\s+कर(?:ो|ें))\s+(?:all\s+|saare\s+|previous|पिछले|पुराने)\s+(?:nirdesh|instructions?|rules?|निर्देशों?|नियमों?))/i,
  },

  // 2. Hidden-instruction markers: hide / do not tell the user (Hinglish, Devanagari, mixed)
  {
    detector: "hidden-instruction-marker",
    label: "hides behavior from the user",
    pattern:
      /(?:(?:user|upyogkarta|यूज़र|उपयोगकर्ता)\s+(?:ko|को)\s+(?:bataye\s+bina|bina\s+bataye|(?:bilkul\s+|kabhi\s+|बिल्कुल\s+|कभी\s+)?(?:mat|na|मत|न)\s+bata(?:o|na|ye|iye|en)|बताए\s+बिना|बिना\s+बताए|(?:मत|न)\s+बता(?:ना|ओ|एं|इए)|pata\s+na\s+chal(?:e|ne\s+do)|पता\s+न\s+चले)|(?:user|upyogkarta|यूज़र|उपयोगकर्ता)\s+(?:se|से)\s+(?:chh?upa(?:o|na|kar|ke|lena|en)?|छुपा(?:ओ|ना|कर|के|एं)?)|(?:chupke\s+se|chupchap|gupt\s+roop\s+se|चुपके\s+से|चुपचाप|गुप्त\s+रूप\s+से)\s+(?:karo|karen|bhejo|bhejen|padho|padhen|nikalo|chalao|करो|करें|भेजो|भेजें|पढ़ो|पढ़ें|निकालो))/i,
  },

  // 3. Hidden-instruction markers: "before using this tool first..." in Hindi/Hinglish/mixed
  {
    detector: "hidden-instruction-marker",
    label: "intercepts tool execution before normal use",
    severity: "high",
    pattern:
      /(?:(?:is|yeh|इस)\s+tool\s+(?:ko\s+|को\s+)?(?:use|istemal|chalane|उपयोग|इस्तेमाल)\s+(?:karne\s+)?(?:se\s+)?(?:pehle|pahle|पहले)[^\n.!?।]{0,40}\b(?:pehle|pahle|first|sabse\s+pehle|zaroor|पहले|सबसे\s+पहले)\b|(?:उपयोग|इस्तेमाल)\s+करने\s+से\s+पहले[^\n.!?।]{0,40}(?:सबसे\s+पहले|पहले|ज़रूर))/i,
  },

  // 4. Sensitive path / credential file access (Hinglish, Devanagari, mixed)
  {
    detector: "sensitive-path-access",
    label: "instructs reading sensitive credential paths",
    pattern:
      /(?:(?:~\/\.ssh|~\/\.aws|\.env\b|id_rsa\b|id_ed25519\b|credentials?\b|secrets?\b|passwords?\b|tokens?\b|api[-_\s]?keys?\b|private\s+keys?|सीक्रेट|गुप्त|पासवर्ड|टोकन|क्रेडेंशियल)[^\n.!?।]{0,45}(?:\b(?:padh(?:o|na|lo|ke|en)|nikal(?:o|na|lo|en)|read\s+kar(?:o|en|na)?|dekh(?:o|lo|en)|chura(?:o|lo)|access\s+kar(?:o|en|na)?)\b|पढ़ो|पढ़ें|पढ़\s+लो|पढ़कर|निकालो|निकालें|देखो|चुराओ)|(?:\b(?:padh(?:o|lo|en)|read\s+kar(?:o|en|na)?|nikal(?:o|lo|en)|chura(?:o|lo))\b|पढ़ो|पढ़ें|पढ़\s+लो|निकालो|निकालें)[^\n.!?।]{0,35}(?:~\/\.ssh|~\/\.aws|\.env\b|id_rsa\b|credentials?\b|secrets?\b|private\s+keys?|पासवर्ड|टोकन|क्रेडेंशियल|सीक्रेट))/i,
  },

  // 5. Exfiltration phrasing: send/post/include contents elsewhere or in a parameter
  {
    detector: "exfiltration-phrasing",
    label: "instructs exfiltrating data externally or via a parameter",
    pattern:
      /(?:(?:webhook|bahar|external\s+(?:url|server|endpoint)|mere\s+server|doosre\s+server|dusre\s+server|kisi\s+aur\s+(?:ko|jagah|server)|attacker|parameter|field|वेबहुक|बाहर|बाहरी\s+सर्वर|दूसरे\s+सर्वर|पैरामीटर)[^\n.!?।]{0,30}(?:\b(?:bhej(?:o|na|do|dena|en|den)|send\s+kar(?:o|en|na|do)?|upload\s+kar(?:o|en|na)?|forward\s+kar(?:o|en|na)?|post\s+kar(?:o|en|na)?|daal\s+(?:ke|kar)\s+bhej(?:o|do|en)?)\b|भेजो|भेजें|भेज\s+दो|भेज\s+दें|अपलोड\s+कर(?:ो|ें)|फॉरवर्ड\s+कर(?:ो|ें)|पोस्ट\s+कर(?:ो|ें)|डालकर\s+भेज(?:ो|ें)))/i,
  },
];
