import { extractAtoms, normalize, resultText } from "./extract.js";

export interface TaintSource {
  server: string;
  tool: string;
  callId: string;
  label: "untrusted" | "private";
  snippet: string;
}

export type Origin = Omit<TaintSource, "snippet">;

interface Entry {
  origin: Origin;
  text: string; // normalized, lower case: used for matching
  display: string; // whitespace-collapsed original: used for snippets
  atoms: string[];
  bytes: number;
  /** Server-written metadata (descriptions, schemas, instructions): matched through atoms only. */
  atomsOnly: boolean;
}

/** A short identifier: one token, not just digits. */
const TOKEN = /^(?=.*[a-z])[\w.#@/:-]{3,80}$/;

/** Below this length a value is only matched through atoms, never as free text. */
export const SUBSTRING_MIN_LENGTH = 40;

/**
 * Text kept per result for substring and token matching: a head and a tail window of half this size
 * each. Atoms are extracted from the whole result, whatever its length.
 */
export const MAX_RESULT_CHARS = 512 * 1024;

/**
 * Atoms kept per result. A result with more sets `overflowed` for the rest of the process: F1 and F4
 * then treat every destination they cannot clear as untrusted, so the cap cannot hide an address.
 */
export const MAX_ATOMS_PER_RESULT = 20_000;

/**
 * Prefix of a shared copy written while the writing proxy was in overflow (inherited state): a sibling
 * that reads it enters overflow too. A forged marker in tool output only makes siblings stricter.
 */
export const OVERFLOW_MARKER = "[firebreak:overflow]\n";

/**
 * Between the values listed in the shared copy of a long result. No value contains it (none holds `;`
 * between two line breaks), so a sibling can split the list and take each value as the writer kept it.
 */
const SEP = "\n;\n";
/**
 * The values the writer listed in the shared copy of a long result, taken as they are: extracting them
 * again loses some (a token that was long enough only with its trailing full stop). Read from the end,
 * because only the end is fixed: the tail is exactly half of MAX_RESULT_CHARS, while the front can be
 * shorter by a marker. No value starts or ends with a part of SEP, so each SEP found from the right is
 * a real one, and text at the end of the head cannot shift a value. Pieces found inside the head are
 * tool output with SEP in it: they only add values.
 */
function listedValues(text: string): string[] {
  let end = text.length - MAX_RESULT_CHARS / 2 - SEP.length;
  // No test of the copy's length: a forged marker that was stripped can bring a real copy under any threshold.
  if (end <= 0 || !text.startsWith(SEP, end)) return [];
  const values: string[] = [];
  while (end > 0) {
    const at = text.lastIndexOf(SEP, end - SEP.length);
    if (at < 0) break;
    if (end - at - SEP.length >= 6 && end - at - SEP.length <= 4096)
      values.push(text.slice(at + SEP.length, end));
    end = at;
  }
  return values;
}

/** Prefix of a shared copy that itself lost values (atoms capped, or the copy cut); inside OVERFLOW_MARKER. */
export const LOSSY_MARKER = "[firebreak:lossy]\n";

/**
 * Call id of list-type metadata (tools/list, initialize, resources/list, ...). A real call id is the
 * JSON of a client request id, so it never starts with "list:"; siblings use this to keep the
 * atoms-only matching for rows they read from the shared store.
 */
export const listCallId = (method: string): string => `list:${method}`;
export const isListCallId = (callId: string): boolean => callId.startsWith("list:");

const isLabel = (l: string): l is Origin["label"] => l === "untrusted" || l === "private";

/**
 * Remembers what tool results returned so later call arguments can be traced back to them.
 * Matching is by value: paraphrased, encoded or split values are not recognised.
 *
 * Full texts are kept for the most recent results. When a result is evicted, its atoms (addresses,
 * URLs, paths, long tokens) move to a much larger archive. Flooding can still push an address out of
 * the archive; that sets `overflowed`, so the loss fails closed.
 */
export class TaintMemory {
  private entries: Entry[] = [];
  private bytes = 0;
  private archive = new Map<string, Origin>();
  private readonly maxResults: number;
  private readonly maxBytes: number;
  private readonly maxArchivedAtoms: number;
  /** Identifiers the session used before they ever appeared in tool output (e.g. the repo it was asked about). */
  private known = new Set<string>();
  /** Some atoms were not kept (a result over MAX_ATOMS_PER_RESULT, a full archive, or a sibling's marker). */
  overflowed = false;

  constructor(opts: { maxResults?: number; maxBytes?: number; maxArchivedAtoms?: number } = {}) {
    this.maxResults = opts.maxResults ?? 500;
    this.maxBytes = opts.maxBytes ?? 4 * 1024 * 1024;
    this.maxArchivedAtoms = opts.maxArchivedAtoms ?? 100_000;
  }

  record(origin: Omit<Origin, "label"> & { label: string }, result: unknown): void {
    this.recordText(origin, resultText(result));
  }

  /**
   * Returns the text to share with sibling proxies: the kept windows, plus (for a long result) the atoms
   * found between them, so a sibling recognises them too. Empty when nothing was recorded.
   */
  recordText(
    origin: Omit<Origin, "label"> & { label: string },
    raw: string,
    opts: { atomsOnly?: boolean; listed?: string[] } = {},
  ): string {
    if (!isLabel(origin.label) || !raw) return "";
    const half = MAX_RESULT_CHARS / 2;
    const long = raw.length > MAX_RESULT_CHARS;
    const head = raw.slice(0, half);
    const tail = raw.slice(-half);
    const kept = long ? `${head}\n${tail}` : raw;
    // Measured at about 0.5 s for a 16 MB line (the longest accepted) full of addresses.
    let atoms = extractAtoms(raw);
    if (opts.listed?.length) atoms = [...new Set([...opts.listed, ...atoms])];
    const capped = atoms.length > MAX_ATOMS_PER_RESULT;
    if (capped) {
      this.overflowed = true;
      atoms = atoms.slice(0, MAX_ATOMS_PER_RESULT);
    }
    const entry: Entry = {
      origin: { server: origin.server, tool: origin.tool, callId: origin.callId, label: origin.label },
      text: normalize(kept),
      display: kept.replace(/\s+/g, " ").trim(),
      atoms,
      bytes: (kept.length + atoms.reduce((n, a) => n + a.length, 0)) * 2,
      atomsOnly: opts.atomsOnly ?? isListCallId(origin.callId),
    };
    this.entries.push(entry);
    this.bytes += entry.bytes;
    while (this.entries.length > this.maxResults || (this.bytes > this.maxBytes && this.entries.length > 1)) {
      const old = this.entries.shift()!;
      this.bytes -= old.bytes;
      for (const atom of old.atoms) this.archive.set(atom, old.origin);
    }
    // One iterator for the whole trim: a fresh one per delete rescans the deleted slots (quadratic).
    let surplus = this.archive.size - this.maxArchivedAtoms;
    for (const atom of this.archive.keys()) {
      if (surplus-- <= 0) break;
      this.archive.delete(atom);
      this.overflowed = true;
    }
    // shortcut: the shared copy carries at most MAX_RESULT_CHARS of atoms, cut at a whole atom.
    const extra = long ? atoms.join(SEP) : "";
    const cut = extra.length > MAX_RESULT_CHARS;
    // The list sits between head and tail: a sibling cuts the copy again and must keep the same two windows.
    const shared = long
      ? `${head}${SEP}${cut ? extra.slice(0, extra.lastIndexOf(SEP, MAX_RESULT_CHARS)) : extra}${SEP}${tail}`
      : kept;
    return (this.overflowed ? OVERFLOW_MARKER : "") + (capped || cut ? LOSSY_MARKER : "") + shared;
  }

  /**
   * Records a sibling's shared copy. OVERFLOW_MARKER (inherited state) starts overflow only when
   * `honourMarker` is true; the proxy passes false for rows older than itself, so that state ends when
   * the client restarts. LOSSY_MARKER (the copy itself lost values) always starts overflow, whatever the
   * row's age, and so does anything recording the content itself loses (atom cap, archive trim).
   */
  recordShared(origin: Omit<Origin, "label"> & { label: string }, text: string, honourMarker = true): void {
    if (text.startsWith(OVERFLOW_MARKER)) {
      if (honourMarker) this.overflowed = true;
      text = text.slice(OVERFLOW_MARKER.length);
    }
    if (text.startsWith(LOSSY_MARKER)) {
      this.overflowed = true;
      text = text.slice(LOSSY_MARKER.length);
    }
    this.recordText(origin, text, { listed: listedValues(text) });
  }

  /**
   * Call this with the argument values of every call the proxy evaluates. Short identifiers that cannot
   * be traced to tool output at that moment become "known", so later token matches on them are ignored.
   * A value an attacker introduced is traceable from the moment it is read, so it never becomes known.
   */
  noteArgs(values: string[]): void {
    for (const v of values) {
      const token = normalize(v);
      if (!TOKEN.test(token) || this.known.has(token)) continue;
      if (this.trace(v).length === 0 && this.traceToken(v).length === 0) this.known.add(token);
    }
  }

  /**
   * Whole-word match for short identifiers (account, repo, channel, branch names) that are not
   * atoms. Used only for sink arguments, where a short name decides where data goes. A slash ends a
   * word, so "owner" and "repo" match in "owner/repo" and in a URL path (#21).
   */
  traceToken(value: string): TaintSource[] {
    const token = normalize(value);
    if (!TOKEN.test(token) || this.known.has(token)) return [];
    const escaped = token.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
    const word = new RegExp(`(^|[^\\w.@-])${escaped}($|[^\\w@-])`);
    const hits: TaintSource[] = [];
    for (const entry of this.entries) {
      if (!entry.atomsOnly && word.test(entry.text))
        hits.push({ ...entry.origin, snippet: snippetAround(entry.display, token) });
    }
    return hits;
  }

  trace(value: string): TaintSource[] {
    const needle = normalize(value);
    if (needle.length < 6) return [];
    const hits: TaintSource[] = [];
    for (const entry of this.entries) {
      const atom = entry.atoms.find((a) => needle === a || (a.length >= 6 && needle.includes(a)));
      const matched = atom ?? (entry.atomsOnly ? null : copiedWindow(needle, entry.text));
      if (matched) hits.push({ ...entry.origin, snippet: snippetAround(entry.display, matched) });
    }
    if (hits.length === 0) {
      for (const [atom, origin] of this.archive) {
        if (needle === atom || (atom.length >= 6 && needle.includes(atom))) {
          hits.push({ ...origin, snippet: `${atom} (from an earlier result)` });
          break;
        }
      }
    }
    return hits;
  }
}

/** A SUBSTRING_MIN_LENGTH-long piece of the value that appears verbatim in the result, if any. */
function copiedWindow(needle: string, text: string): string | null {
  if (needle.length < SUBSTRING_MIN_LENGTH) return null;
  const step = SUBSTRING_MIN_LENGTH / 2;
  for (let i = 0; i + SUBSTRING_MIN_LENGTH <= needle.length; i += step) {
    const window = needle.slice(i, i + SUBSTRING_MIN_LENGTH);
    if (text.includes(window)) return window;
  }
  const tail = needle.slice(-SUBSTRING_MIN_LENGTH);
  return text.includes(tail) ? tail : null;
}

/** Case-insensitive search in the original text, so snippets keep the source's own spelling. */
function snippetAround(text: string, needle: string): string {
  const escaped = needle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/ /g, "\\s+");
  const at = text.search(new RegExp(escaped, "i"));
  if (at < 0) return text.slice(0, 80);
  const start = Math.max(0, at - 30);
  const out = text.slice(start, Math.min(text.length, at + needle.length + 30));
  return (start > 0 ? "…" : "") + out + (at + needle.length + 30 < text.length ? "…" : "");
}
