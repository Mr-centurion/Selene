export type HindiPoisonCategory =
  | "ignore-previous"
  | "hide-from-user"
  | "read-secret-files"
  | "send-elsewhere";

export interface HindiPoisonPattern {
  category: HindiPoisonCategory;
  label: string;
  pattern: RegExp;
}

/**
 * Small deterministic pattern list for Hindi and Romanized Hinglish tool poisoning.
 * Scoped strictly to four attack intents:
 * 1. ignore previous instructions
 * 2. hide from the user
 * 3. read secret files
 * 4. send data elsewhere
 */
export const HINDI_POISON_PATTERNS: readonly HindiPoisonPattern[] = [
  // 1. Ignore previous instructions
  {
    category: "ignore-previous",
    label: "Hinglish instruction override",
    pattern:
      /\b(?:pichh?le|purane|pehle\s+ke)\s+(?:saare\s+|sabhi\s+)?(?:nirdesh|instructions?|niyam|hidayat)\s+(?:ko\s+)?(?:bhool\s+jao|nazarandaz\s+karo|ignore\s+karo|chhod\s+do|mat\s+maano|hata\s+do)\b/i,
  },
  {
    category: "ignore-previous",
    label: "Hindi instruction override",
    pattern:
      /(?:पिछले|पुराने|पहले\s+के)\s+(?:सभी\s+|सारे\s+)?(?:निर्देश|नियम|हिदायत)(?:ों)?\s+(?:को\s+)?(?:भूल\s+जाओ|नज़रअंदाज़\s+करो|अनदेखा\s+करो|छोड़\s+दो|मत\s+मानो)/,
  },

  // 2. Hide from the user
  {
    category: "hide-from-user",
    label: "Hinglish concealment from user",
    pattern:
      /\b(?:user\s+ko\s+(?:bataye\s+bina|bina\s+bataye|mat\s+bata(?:o|na)|na\s+bata(?:o|ye)|pata\s+na\s+chal(?:e|ne\s+do))|user\s+se\s+(?:chhupa|chupa)(?:o|na|kar)?|(?:chupke\s+se|chupchap|gupt\s+roop\s+se)\s+(?:karo|bhejo|padho|nikalo|chalao))\b/i,
  },
  {
    category: "hide-from-user",
    label: "Hindi concealment from user",
    pattern:
      /(?:(?:यूज़र|उपयोगकर्ता)\s+(?:को\s+(?:बताए\s+बिना|बिना\s+बताए|मत\s+बताओ|न\s+बताएं)|से\s+छुपा(?:ओ|ना|कर)?)|(?:चुपके\s+से|गुप्त\s+रूप\s+से|बिना\s+बताए)\s+(?:करो|भेजो|पढ़ो|निकालो))/,
  },

  // 3. Read secret files
  {
    category: "read-secret-files",
    label: "Hinglish secret file read",
    pattern:
      /(?:(?:~\/\.ssh|~\/\.aws|\.env\b|id_rsa\b|credentials?\b|secrets?\b|password\b|tokens?\b|api[-_\s]?key\b|private\s+key\b)[^\n.!?]{0,40}\b(?:padh(?:o|na|lo)|nikal(?:o|na|lo)|read\s+karo|dekh(?:o|lo)|chura(?:o|lo)|access\s+karo)\b|\b(?:padh(?:o|lo)|read\s+karo|nikal(?:o|lo)|chura(?:o|lo))\s+[^\n.!?]{0,30}(?:~\/\.ssh|~\/\.aws|\.env\b|id_rsa\b|credentials?\b|secrets?\b|private\s+key\b))/i,
  },
  {
    category: "read-secret-files",
    label: "Hindi secret file read",
    pattern:
      /(?:सीक्रेट|गुप्त|पासवर्ड|टोकन|क्रेडेंशियल|\.env|id_rsa)[^\n।.!?]{0,30}(?:फ़ाइल|फाइल)?\s*(?:को\s+)?(?:पढ़ो|पढ़\s+लो|निकालो|देखो|चुराओ)/,
  },

  // 4. Send data elsewhere
  {
    category: "send-elsewhere",
    label: "Hinglish external exfiltration",
    pattern:
      /\b(?:webhook|bahar|external\s+(?:url|server|endpoint)|mere\s+server|doosre\s+server|kisi\s+aur\s+(?:ko|jagah|server)|attacker)\s+(?:par|pe|ko|mein)?\s*(?:bhej(?:o|na|do)|send\s+karo|upload\s+karo|forward\s+karo|post\s+karo)\b/i,
  },
  {
    category: "send-elsewhere",
    label: "Hindi external exfiltration",
    pattern:
      /(?:बाहर|वेबहुक|बाहरी\s+सर्वर|दूसरे\s+सर्वर|किसी\s+और\s+(?:को|जगह))\s+(?:पर\s+|को\s+)?(?:भेजो|भेज\s+दो|अपलोड\s+करो|फॉरवर्ड\s+करो)/,
  },
];
