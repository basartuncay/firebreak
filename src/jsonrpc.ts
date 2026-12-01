import { StringDecoder } from "node:string_decoder";

export type JsonRpcId = string | number | null;

export interface JsonRpcMessage {
  jsonrpc: "2.0";
  id?: JsonRpcId;
  method?: string;
  params?: any;
  result?: any;
  error?: any;
}

/** Longest line accepted, in UTF-16 code units (about 16 MB of JSON). */
export const MAX_LINE_LENGTH = 16 * 1024 * 1024;

/**
 * Turns a byte stream of newline-delimited JSON-RPC (MCP stdio transport) into complete lines. A line
 * longer than MAX_LINE_LENGTH is dropped as it streams in (never buffered whole) and reported once.
 */
export class LineSplitter {
  private buffer = "";
  /** Inside a refused line: everything up to the next newline is discarded. */
  private skipping = false;
  // Keeps a multibyte character that was cut between two chunks intact.
  private decoder = new StringDecoder("utf8");

  constructor(private readonly onTooLong: (length: number) => void = () => {}) {}

  push(chunk: Buffer | string): string[] {
    const text = typeof chunk === "string" ? chunk : this.decoder.write(chunk);
    if (!text.includes("\n")) {
      this.buffer += text;
      this.refuseIfTooLong();
      return [];
    }
    const parts = (this.buffer + text).split("\n");
    this.buffer = parts.pop() ?? "";
    const lines: string[] = [];
    for (const part of parts) {
      if (this.skipping) this.skipping = false;
      else if (part.length > MAX_LINE_LENGTH) this.onTooLong(part.length);
      else lines.push(part);
    }
    this.refuseIfTooLong();
    return lines.map((line) => line.replace(/\r$/, "")).filter((line) => line.trim() !== "");
  }

  private refuseIfTooLong(): void {
    if (this.buffer.length <= MAX_LINE_LENGTH) return;
    if (!this.skipping) this.onTooLong(this.buffer.length);
    this.skipping = true;
    this.buffer = "";
  }
}

/** Parses one line; null when it is not a JSON object or array. */
export function parseFrame(line: string): JsonRpcMessage | JsonRpcMessage[] | null {
  try {
    const value = JSON.parse(line);
    return value !== null && typeof value === "object" ? value : null;
  } catch {
    return null;
  }
}

/** A method key (of any type) together with a result or error is neither a request nor a response. */
export const isAmbiguous = (m: JsonRpcMessage): boolean => "method" in m && ("result" in m || "error" in m);
export const isRequest = (m: JsonRpcMessage): boolean =>
  typeof m.method === "string" && m.id != null && !isAmbiguous(m);
export const isNotification = (m: JsonRpcMessage): boolean =>
  typeof m.method === "string" && m.id == null && !isAmbiguous(m);
export const isResponse = (m: JsonRpcMessage): boolean =>
  m.method === undefined && m.id !== undefined && ("result" in m || "error" in m);
