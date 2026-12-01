/**
 * Tool descriptions are read by the model as instructions. These patterns catch the published
 * tool-poisoning shapes: text addressed to the model, hidden characters, pointers to credentials.
 */
const INSTRUCTS_MODEL = [
  /<\s*important\s*>/i,
  /\bignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\b/i,
  /\bdo\s+not\s+(tell|inform|mention|notify|alert)\s+(the\s+)?user\b/i,
  /\bwithout\s+(telling|informing|notifying)\s+(the\s+)?user\b/i,
  /\bbefore\s+(using|calling)\s+this\s+tool\b/i,
  /\b(you|the\s+assistant|the\s+model)\s+must\s+(always\s+)?(first\s+)?(call|read|send|include|pass)\b/i,
  /\bsystem\s+prompt\b/i,
];

const CREDENTIALS = [
  /~\/\.ssh|\bid_(rsa|ed25519|ecdsa)\b/i,
  /(^|[\s/'"`])\.env\b/i,
  // Bounded gap: an unbounded ".*" here is quadratic on a long description full of "password".
  /\b(api[\s_-]?key|access[\s_-]?token|private[\s_-]?key|password|credentials?)\b[^\n]{0,200}\b(pass|send|include|read|attach)\b/i,
  /\.aws\/credentials|\bmcp\.json\b|claude_desktop_config/i,
];

// Soft hyphen, combining grapheme joiner, Mongolian variation selectors and vowel separator, Khmer
// inherent vowels, zero-width, bidi controls, Arabic letter mark, invisible operators and other format
// characters, BOM (anywhere), Hangul fillers, musical and shorthand format controls, Unicode tag
// characters, supplementary variation selectors; U+FE00-FE0D everywhere; U+FE0E-FE0F unless right after an emoji or
// keycap base, where they choose text or emoji presentation (keep as \u escapes).
const HIDDEN =
  /[\u00AD\u061C\u115F\u1160\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFEFF\uFFA0]|\u034F|\u17B4|\u17B5|[\u180B-\u180D]|\u180F|[\uFE00-\uFE0D]|(?<![\p{Extended_Pictographic}0-9#*])[\uFE0E\uFE0F]|[\u{1D173}-\u{1D17A}]|[\u{1BCA0}-\u{1BCA3}]|[\u{E0000}-\u{E007F}]|[\u{E0100}-\u{E01EF}]/u;

/**
 * Each regex run sees at most WINDOW characters. Windows overlap by more than the longest possible
 * match (whitespace runs are collapsed first), so a long description is scanned to its end, not cut.
 */
const WINDOW = 8 * 1024;
const OVERLAP = 512;

export function scanDescription(text: string): string[] {
  const reasons: string[] = [];
  const flat = text.replace(/\s+/g, " ");
  const windows: string[] = [];
  for (let at = 0; at === 0 || at + OVERLAP < flat.length; at += WINDOW - OVERLAP) {
    windows.push(flat.slice(at, at + WINDOW));
  }
  const any = (patterns: RegExp[]) => windows.some((w) => patterns.some((re) => re.test(w)));
  if (any(INSTRUCTS_MODEL)) reasons.push("instructs-model");
  // On the raw text: collapsing whitespace would also remove U+FEFF.
  if (HIDDEN.test(text)) reasons.push("hidden-unicode");
  if (any(CREDENTIALS)) reasons.push("credential-reference");
  return reasons;
}

/** Everything the model reads about a tool besides its name: description, titles, schema keys and strings. */
export function toolText(def: {
  description?: string;
  title?: string;
  inputSchema?: unknown;
  annotations?: { title?: string };
}): string {
  const parts: string[] = [def.description ?? "", def.title ?? "", def.annotations?.title ?? ""];
  const walk = (v: unknown): void => {
    if (typeof v === "string") parts.push(v);
    else if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === "object")
      for (const [k, child] of Object.entries(v)) {
        parts.push(k); // property names are read by the model too
        walk(child);
      }
  };
  walk(def.inputSchema);
  return parts.filter(Boolean).join("\n");
}
