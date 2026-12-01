/**
 * Values that identify a destination or carry data: what an injected instruction tends to smuggle in.
 * Every quantifier is bounded: this runs on attacker-controlled text, so no pattern may backtrack
 * quadratically on a long run of similar characters.
 */
const PATTERNS: RegExp[] = [
  /[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,8}/gi, // email
  /\b(?:https?|ftp|wss?):\/\/[^\s"'<>)\]]{1,2048}/gi, // URL
  /(?:^|[\s"'(=])((?:~|\/)[\w.-]{0,255}(?:\/[\w.-]{1,255}){1,32})/g, // absolute or home path (captured)
  /\+?\d[\d\s().-]{7,40}\d/g, // phone-like
  /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/gi, // IBAN-like, any case: atoms are stored lower-cased and read back
];

const TOKEN_SPLIT = /[^A-Za-z0-9_\-+/=.]+/;

export const ATOM_MIN_LENGTH = 24;
const ATOM_MAX_LENGTH = 512;

function add(atoms: Set<string>, raw: string): void {
  const value = raw.trim().replace(/[.,;:!?]+$/, "");
  if (value.length < 6) return;
  if (/^\d[\d\s().-]*$/.test(value) && value.replace(/\D/g, "").length < 9) return;
  atoms.add(value.toLowerCase());
  if (/^[a-z]+:\/\//i.test(value)) {
    try {
      atoms.add(new URL(value).hostname.toLowerCase());
    } catch {
      // not a parseable URL; the raw value is still kept
    }
  }
}

export function extractAtoms(text: string): string[] {
  const atoms = new Set<string>();
  for (const pattern of PATTERNS) {
    if (pattern.source.includes("@") && !text.includes("@")) continue;
    for (const match of text.matchAll(pattern)) add(atoms, match[1] ?? match[0]);
  }
  // Long opaque tokens (keys, ids, hashes): a linear split instead of a regex scan.
  for (const piece of text.split(TOKEN_SPLIT)) {
    if (piece.length >= ATOM_MIN_LENGTH && piece.length <= ATOM_MAX_LENGTH) add(atoms, piece);
  }
  return [...atoms];
}

/**
 * Text the model may see in a result (tool result, resource, prompt, error): every string and number
 * leaf, whatever field it is in. Only binary payloads (base64 `blob`, image and audio `data`) are skipped.
 */
export function resultText(result: unknown): string {
  const parts: string[] = [];
  const walk = (v: unknown): void => {
    if (typeof v === "string") parts.push(v);
    else if (typeof v === "number" && Number.isFinite(v)) parts.push(String(v));
    else if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === "object") {
      const binary = (v as { type?: unknown }).type === "image" || (v as { type?: unknown }).type === "audio";
      for (const [k, child] of Object.entries(v)) {
        if (k === "blob" || (binary && k === "data")) continue;
        walk(child);
      }
    }
  };
  if (result != null && typeof result === "object") walk(result);
  return parts.join("\n");
}

export const normalize = (s: string): string => s.toLowerCase().replace(/\s+/g, " ").trim();
