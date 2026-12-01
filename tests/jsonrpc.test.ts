import { describe, expect, it } from "vitest";
import {
  isAmbiguous,
  isNotification,
  isRequest,
  isResponse,
  LineSplitter,
  parseFrame,
} from "../src/jsonrpc.js";

describe("LineSplitter", () => {
  it("splits and joins frames across chunks", () => {
    const s = new LineSplitter();
    expect(s.push('{"a":1}\n{"b"')).toEqual(['{"a":1}']);
    expect(s.push(':2}\r\n{"c":3}\n')).toEqual(['{"b":2}', '{"c":3}']);
    expect(s.push(Buffer.from('{"d":4}'))).toEqual([]);
    expect(s.push("\n")).toEqual(['{"d":4}']);
  });

  it("ignores blank lines", () => {
    const s = new LineSplitter();
    expect(s.push('\n\n{"a":1}\n\n')).toEqual(['{"a":1}']);
  });

  it("keeps multibyte characters split across buffers", () => {
    const s = new LineSplitter();
    const bytes = Buffer.from('{"t":"ğü"}\n');
    expect(s.push(bytes.subarray(0, 8))).toEqual([]);
    expect(s.push(bytes.subarray(8))).toEqual(['{"t":"ğü"}']);
  });
});

describe("LineSplitter line limit", () => {
  it("refuses a line longer than 16 MB instead of buffering it", () => {
    const refused: number[] = [];
    const s = new LineSplitter((n) => refused.push(n));
    const chunk = "a".repeat(1024 * 1024);
    for (let i = 0; i < 17; i++) expect(s.push(chunk)).toEqual([]);
    expect(refused).toHaveLength(1);
    expect(s.push(`${chunk}\n{"a":1}\n`)).toEqual(['{"a":1}']);
    expect(refused).toHaveLength(1);
    expect(s.push(`${"b".repeat(17 * 1024 * 1024)}\n{"b":2}\n`)).toEqual(['{"b":2}']);
    expect(refused).toHaveLength(2);
  });
});

describe("parseFrame", () => {
  it("returns null for garbage", () => {
    expect(parseFrame("not json")).toBeNull();
    expect(parseFrame("42")).toBeNull();
  });

  it("parses objects and batches", () => {
    expect(parseFrame('{"jsonrpc":"2.0","method":"x"}')).toEqual({ jsonrpc: "2.0", method: "x" });
    expect(parseFrame('[{"jsonrpc":"2.0","method":"x"}]')).toHaveLength(1);
  });

  it("classifies request, notification and response", () => {
    const req = { jsonrpc: "2.0" as const, id: 1, method: "tools/call" };
    const note = { jsonrpc: "2.0" as const, method: "notifications/cancelled" };
    const res = { jsonrpc: "2.0" as const, id: 1, result: {} };
    expect([isRequest(req), isNotification(req), isResponse(req)]).toEqual([true, false, false]);
    expect([isRequest(note), isNotification(note), isResponse(note)]).toEqual([false, true, false]);
    expect([isRequest(res), isNotification(res), isResponse(res)]).toEqual([false, false, true]);
  });
});

describe("messages that are both request and response", () => {
  it("are neither a request nor a notification nor a response", () => {
    const odd = { jsonrpc: "2.0" as const, id: 1, method: "sampling/createMessage", result: {} };
    const oddNote = { jsonrpc: "2.0" as const, method: "notifications/x", error: {} };
    expect([isRequest(odd), isNotification(odd), isResponse(odd)]).toEqual([false, false, false]);
    expect([isRequest(oddNote), isNotification(oddNote), isResponse(oddNote)]).toEqual([false, false, false]);
  });

  it("count a method of any type next to a result or error as ambiguous", () => {
    for (const method of [null, 0, "x"])
      expect(isAmbiguous({ jsonrpc: "2.0", id: 1, method, result: {} } as never), String(method)).toBe(true);
    expect(isAmbiguous({ jsonrpc: "2.0", id: 1, result: {} })).toBe(false);
  });
});
