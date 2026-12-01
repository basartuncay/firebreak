import { describe, expect, it } from "vitest";
import { extractAtoms } from "../src/provenance/extract.js";
import { LOSSY_MARKER, MAX_RESULT_CHARS, OVERFLOW_MARKER, TaintMemory } from "../src/provenance/taint.js";

/**
 * A second proxy reads a long result only through its shared copy. Whatever the proxy that read the
 * result can trace, the second one must trace too: four findings of the sixth review were values that
 * did not survive that copy. Generated cases, fixed seeds.
 */
describe("the shared copy of a long result loses no value", () => {
  let seed = 1;
  const rnd = () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed / 0x7fffffff;
  };
  const pick = <T>(a: readonly T[]): T => a[Math.floor(rnd() * a.length)] as T;
  const ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const str = (n: number, alphabet = ALNUM) => Array.from({ length: n }, () => pick([...alphabet])).join("");
  const digits = (n: number) => str(n, "0123456789");
  const mixCase = (s: string) => [...s].map((c) => (rnd() < 0.5 ? c.toLowerCase() : c)).join("");

  const kinds: (() => string)[] = [
    () =>
      `${str(1 + Math.floor(rnd() * 12))}${pick(["", ".", "+", "_"])}${str(3)}@${str(4)}.${pick(["io", "Example", "co.uk"])}`,
    () =>
      `${pick(["https", "HTTP", "ftp", "wss"])}://${pick([`${str(6)}.example`, `${digits(2)}.${digits(1)}.${digits(1)}.${digits(2)}`])}/${str(5)}${pick(["", `;jsessionid=${str(8)}`, `?a=${str(4)}&b=;${str(3)}`, "..."])}`,
    () => `${pick(["/", "~/", "/Users/"])}${str(4)}/${str(5)}${pick(["", ".txt", "."])}`,
    () =>
      pick([
        `+1 ${digits(3)} ${digits(3)} ${digits(4)}`,
        `${digits(3)}-${digits(3)}-${digits(4)}`,
        `(${digits(3)}) ${digits(3)}-${digits(4)}`,
        `${digits(3)}.${digits(3)}.${digits(4)}`,
        `0${digits(3)} ${digits(7)}`,
      ]),
    () => {
      const iban = `${str(2, UPPER)}${digits(2)}${str(11 + Math.floor(rnd() * 15), `${UPPER}0123456789`)}`;
      return pick([iban, iban.toLowerCase(), mixCase(iban)]);
    },
    () => `${str(20 + Math.floor(rnd() * 40), `${ALNUM}_-+/=.`)}${pick(["", ".", "..", "=", "!"])}`,
  ];
  const between = [" ", "\n", " or ", ", ", "; ", "\t", "(", ")", "=", "'", '"', " - ", ":", "."];
  const origin = { server: "web", tool: "fetch", callId: "1", label: "untrusted" as const };
  const pad = "lorem ipsum dolor sit amet ".repeat(Math.ceil(MAX_RESULT_CHARS / 2 / 27) + 40);

  // Traced by the writer only as a listed value: long enough only with its full stop, and not in a window.
  const LISTED_ONLY = "acct_7f3k9q2m1x8z4b6n0w";
  const half = MAX_RESULT_CHARS / 2;
  const viaCopy = (raw: string, honourMarker = true) => {
    const writer = new TaintMemory();
    const sibling = new TaintMemory();
    sibling.recordShared(origin, writer.recordText(origin, raw), honourMarker);
    expect(writer.trace(LISTED_ONLY)).not.toEqual([]);
    return sibling;
  };

  it("when the head window ends in the first characters of the separator", () => {
    for (const end of ["\n;", "\n", ";", "\n;\n", ";\n;"]) {
      const raw = `${"x".repeat(half - end.length)}${end}${pad} pay ${LISTED_ONLY}. ${pad}`;
      expect(raw.slice(0, half).endsWith(end)).toBe(true);
      expect(viaCopy(raw).trace(LISTED_ONLY), JSON.stringify(end)).not.toEqual([]);
    }
  });

  it("when the tail window starts with the last characters of the separator", () => {
    for (const start of [";\n", "\n", ";", "\n;\n", "\n;"]) {
      const raw = `${pad} pay ${LISTED_ONLY}. ${pad}${start}${"x".repeat(half - start.length)}`;
      expect(raw.slice(-half).startsWith(start)).toBe(true);
      expect(viaCopy(raw).trace(LISTED_ONLY), JSON.stringify(start)).not.toEqual([]);
    }
  });

  it("when the result starts with a forged state marker, read before or after a restart", () => {
    for (const marker of [OVERFLOW_MARKER, LOSSY_MARKER, OVERFLOW_MARKER + LOSSY_MARKER]) {
      const raw = `${marker}${pad} pay ${LISTED_ONLY}. ${pad}`;
      for (const honourMarker of [true, false]) {
        const sibling = viaCopy(raw, honourMarker);
        expect(sibling.overflowed || sibling.trace(LISTED_ONLY).length > 0, JSON.stringify(marker)).toBe(
          true,
        );
      }
    }
    expect(
      viaCopy(`${OVERFLOW_MARKER}${pad} pay ${LISTED_ONLY}. ${pad}`, false).trace(LISTED_ONLY),
    ).not.toEqual([]);
  });

  it("when a forged state marker is stripped from a copy with a one-value list (read after a restart)", () => {
    // Kept by the writer only as a listed value: 24 characters with its dots, and no short name.
    const raw = `${OVERFLOW_MARKER}${"x".repeat(half)} pay ab+cd=ef................ now ${"x".repeat(half)}`;
    const writer = new TaintMemory();
    const shared = writer.recordText(origin, raw);
    expect(writer.trace("ab+cd=ef")).not.toEqual([]);
    expect(shared.length - OVERFLOW_MARKER.length).toBeLessThanOrEqual(MAX_RESULT_CHARS);
    const sibling = new TaintMemory();
    sibling.recordShared(origin, shared, false);
    expect(sibling.overflowed).toBe(false);
    expect(sibling.trace("ab+cd=ef")).not.toEqual([]);
  });

  it("when the head holds forged separators", () => {
    const raw = `${"\n;\n".repeat(1000)}${"x".repeat(half - 3004)}\n;${pad} pay ${LISTED_ONLY}. ${pad}`;
    expect(viaCopy(raw).trace(LISTED_ONLY)).not.toEqual([]);
  });

  it("for 40 generated mixes of every kind of value", () => {
    const lost: string[] = [];
    let checked = 0;
    for (let s = 1; s <= 40; s++) {
      seed = s;
      const parts: string[] = [];
      for (let i = 0, n = 5 + Math.floor(rnd() * 40); i < n; i++) parts.push(pick(kinds)(), pick(between));
      const middle = parts.join("");
      const writer = new TaintMemory();
      const sibling = new TaintMemory();
      sibling.recordShared(origin, writer.recordText(origin, `${pad} ${middle} ${pad}`));
      expect(sibling.overflowed).toBe(false);
      for (const value of extractAtoms(middle)) {
        if (writer.trace(value).length === 0) continue;
        checked++;
        if (sibling.trace(value).length === 0) lost.push(`seed ${s}: ${JSON.stringify(value)}`);
      }
    }
    expect(lost).toEqual([]);
    expect(checked).toBeGreaterThan(500);
  });
});
