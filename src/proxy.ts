import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { hostname } from "node:os";
import type { Readable, Writable } from "node:stream";
import { classifyTool, type ToolDef } from "./classify.js";
import {
  isAmbiguous,
  isNotification,
  isRequest,
  isResponse,
  type JsonRpcMessage,
  LineSplitter,
  parseFrame,
} from "./jsonrpc.js";
import { BudgetCounter } from "./policy/budget.js";
import type { Policy } from "./policy/defaults.js";
import { type Evaluation, evaluate, stringLeaves, type ToolStatus } from "./policy/engine.js";
import { scanDescription, toolText } from "./policy/poisoning.js";
import { redactDeep } from "./policy/secrets.js";
import { resultText } from "./provenance/extract.js";
import { listCallId, type Origin, TaintMemory } from "./provenance/taint.js";
import type { ApprovalOutcome } from "./store/audit.js";
import type { Store } from "./store/db.js";

export interface ProxyOptions {
  name: string;
  command: string;
  args: string[];
  policy: Policy;
  /** null when the store could not be opened: the proxy then fails closed for anything not allowed. */
  store: Store | null;
  stdin: Readable;
  stdout: Writable;
  stderr: Writable;
  approvalPollMs?: number;
  /**
   * Proxies with the same group share provenance through the store. Default: every server one client
   * process started (same parent process on this host), overridable with FIREBREAK_GROUP.
   */
  group?: string;
  /** Stop the upstream cleanly on SIGINT/SIGTERM (the CLI sets this; tests do not). */
  handleSignals?: boolean;
}

interface InFlight {
  tool: string;
  args: unknown;
  evaluation: Evaluation;
  approval?: ApprovalOutcome;
  started: number;
}

const key = (id: unknown): string => JSON.stringify(id);

/** Requests whose answers are server-written metadata the model reads: recorded, matched by atoms only. */
const LIST_METHODS = new Set([
  "initialize",
  "tools/list",
  "resources/list",
  "resources/templates/list",
  "prompts/list",
]);

/** Unmatched or malformed upstream responses audited per proxy process; the rest are only counted. */
const MAX_UNMATCHED_AUDITED = 20;

/** Tools accepted from one tools/list; the rest are hidden and denied. */
const MAX_TOOLS = 2000;

/**
 * One argument for `cmd.exe /s /c`, parsed afterwards by the program's MSVCRT/UCRT. Inside double quotes
 * cmd takes & | < > ^ literally, so no carets there. An inner quote becomes "" (UCRT: a literal quote that
 * keeps cmd's quote state); backslashes before a quote or the closing quote are doubled. % cannot be
 * escaped inside quotes, so it is put outside them as ^%.
 */
export function quoteWin(arg: string): string {
  if (/^[\w./:=@-]+$/.test(arg)) return arg;
  const quoted = arg
    .replace(/(\\*)"/g, '$1$1""')
    .replace(/(\\*)%/g, '$1$1"^%"')
    .replace(/(\\+)$/, "$1$1");
  return `"${quoted}"`;
}

export function blockedResult(evaluation: Evaluation, note?: string) {
  const rules = [...new Set(evaluation.findings.map((f) => f.rule))].join(", ");
  const reasons = evaluation.findings.map((f) => f.message).join("; ");
  const text = `Blocked by Firebreak (${rules}): ${reasons}.${note ? ` ${note}` : ""} Tell the user what you tried to do and why it was blocked.`;
  return { content: [{ type: "text", text }], isError: true, resultType: "complete" };
}

/**
 * Relays newline-delimited JSON-RPC between the MCP client (stdin/stdout) and one upstream stdio
 * server. Inspects tools/list and tools/call and records every answer to a client request as taint
 * (the metadata of initialize and the list methods matched by atoms only); other messages pass through
 * unchanged, so the proxy does not depend on the MCP protocol version.
 */
export function runProxy(opts: ProxyOptions): Promise<number> {
  const { name: server, policy, store } = opts;
  const pollMs = opts.approvalPollMs ?? 250;
  const sessionId = randomUUID();
  /** Same clock as the shared store's row timestamps: overflow (state) markers on older rows are not honoured. */
  const startedAt = Date.now();
  const taint = new TaintMemory();
  const budget = new BudgetCounter();
  const tools = new Map<string, ToolDef>();
  const status = new Map<string, ToolStatus>();
  const inFlight = new Map<string, InFlight>();
  /** Methods of forwarded client requests other than tools/call, by id: every answer is text the model reads. */
  const requests = new Map<string, string>();
  /** Tools past MAX_TOOLS in a tools/list: hidden and denied until a later list accepts them. */
  const excessTools = new Set<string>();
  /** Every request id sent upstream; a response matching none of them is never passed to the client. */
  const forwarded = new Set<string>();
  const lastListText = new Map<string, string>();
  /** The initialize instructions address the model: every tool of this server counts as suspicious. */
  let instructionsSuspicious = false;
  let unmatched = 0;
  let overflowLogged = false;
  const noteOverflow = () => {
    if (!taint.overflowed || overflowLogged) return;
    overflowLogged = true;
    log(
      "some addresses read in this session could not be kept (a result too large, or the archive full): every destination that is not allowlisted needs approval until restart; with a fixed FIREBREAK_GROUP, until a restart after a result that lost values has expired (12 hours)",
    );
  };
  const awaiting = new Map<string, { approvalId: number; cancel: () => void }>();
  const log = (msg: string) => opts.stderr.write(`[firebreak:${server}] ${msg}\n`);
  if (!store) log("store unavailable: every call that is not plainly allowed will be denied");
  const trust = policy.servers[server]?.trust ?? "untrusted";
  const group = opts.group ?? process.env.FIREBREAK_GROUP ?? `${hostname()}:${process.ppid}`;
  log(`provenance group ${group}`);
  let synced = 0;
  let syncWarned = false;
  /** Copies of tool output older than the TTL go, checked at most once a minute. */
  const pruneShared = () => {
    try {
      store?.taint.pruneDue();
    } catch (error) {
      log(`could not prune shared provenance: ${(error as Error).message}`);
    }
  };
  pruneShared();
  const pruneTimer = setInterval(pruneShared, 60_000);
  pruneTimer.unref();

  /** Pulls what sibling proxies (other servers of the same client) have read since the last call. */
  const syncSharedTaint = () => {
    if (!store) return;
    pruneShared();
    try {
      for (const row of store.taint.since(group, sessionId, synced)) {
        taint.recordShared(row.origin, row.text, row.ts >= startedAt);
        synced = row.id;
      }
      noteOverflow();
    } catch (error) {
      if (!syncWarned)
        log(`shared provenance unavailable, using this server only: ${(error as Error).message}`);
      syncWarned = true;
    }
  };
  // Rows older than this proxy are read now, into an empty memory, so ignoring their overflow drops nothing read later.
  syncSharedTaint();

  // Windows needs a shell to find npx.cmd and friends; quote every argument so spaces and & | survive.
  const windows = process.platform === "win32";
  const child = spawn(
    windows ? quoteWin(opts.command) : opts.command,
    windows ? opts.args.map(quoteWin) : opts.args,
    {
      stdio: ["pipe", "pipe", "pipe"],
      env: process.env,
      shell: windows,
    },
  );
  let upstreamAlive = true;
  child.stderr.on("data", (d) => opts.stderr.write(d));

  const toClient = (msg: JsonRpcMessage | string) =>
    opts.stdout.write(`${typeof msg === "string" ? msg : JSON.stringify(msg)}\n`);
  const toUpstream = (msg: JsonRpcMessage | string) => {
    if (!upstreamAlive) return;
    if (typeof msg !== "string" && isRequest(msg)) forwarded.add(key(msg.id));
    child.stdin.write(`${typeof msg === "string" ? msg : JSON.stringify(msg)}\n`);
  };

  /** Records text the model will read as untrusted (or private) output of this server. */
  const recordOutput = (origin: Origin, raw: string) => {
    const text = taint.recordText(origin, raw);
    noteOverflow();
    if (store && text) {
      try {
        store.taint.add(group, sessionId, origin, text);
      } catch (error) {
        if (!syncWarned) log(`could not share provenance: ${(error as Error).message}`);
        syncWarned = true;
      }
    }
  };

  const audit = (
    call: InFlight,
    extra: { latencyMs?: number; resultBytes?: number; approval?: ApprovalOutcome },
  ) => {
    if (!store) return;
    try {
      store.audit.append({
        sessionId,
        server,
        tool: call.tool,
        args: redactDeep(call.args),
        provenance: call.evaluation.provenance.map((p) => ({ ...p, value: redactDeep(p.value) })),
        decision: call.evaluation.decision,
        findings: call.evaluation.findings,
        ...((extra.approval ?? call.approval) ? { approval: extra.approval ?? call.approval } : {}),
        ...extra,
      });
    } catch (error) {
      log(`audit write failed: ${(error as Error).message}`);
    }
  };

  const forwardCall = (msg: JsonRpcMessage, call: InFlight) => {
    inFlight.set(key(msg.id), call);
    const kind = classifyTool(server, tools.get(call.tool), policy).kind;
    if (kind !== "read") budget.recordWrite();
    toUpstream(msg);
  };

  const block = (msg: JsonRpcMessage, call: InFlight, note?: string) => {
    audit(call, { latencyMs: Date.now() - call.started });
    toClient({ jsonrpc: "2.0", id: msg.id ?? null, result: blockedResult(call.evaluation, note) });
  };

  async function handleToolCall(msg: JsonRpcMessage) {
    syncSharedTaint();
    const tool = String(msg.params?.name ?? "");
    const args = msg.params?.arguments ?? {};
    let def = tools.get(tool);
    let toolStatus = status.get(tool);
    if (toolStatus === undefined) {
      // Not listed through this process (the client may have cached tools/list): use the pin.
      const pinned = storedPin(tool);
      toolStatus = pinned.status;
      def ??= pinned.def;
    }
    const info = classifyTool(server, def ?? { name: tool }, policy);
    if (excessTools.has(tool)) {
      const message = `tool ${server}/${tool} is past the first ${MAX_TOOLS} tools this server listed, so Firebreak hides and denies it`;
      const evaluation: Evaluation = {
        decision: "deny",
        findings: [{ rule: "F6", decision: "deny", message }],
        provenance: [],
      };
      return block(msg, { tool, args, evaluation, started: Date.now() });
    }
    if (instructionsSuspicious && toolStatus === "ok" && info.kind !== "read") toolStatus = "suspicious";
    let evaluation = evaluate(
      { server, tool, args },
      {
        tool: info,
        toolStatus,
        taint,
        policy,
        budget,
      },
    );
    if (!store && evaluation.decision === "confirm") {
      evaluation = { ...evaluation, decision: "deny" };
    }
    taint.noteArgs(stringLeaves(args).map((l) => l.value));
    const call: InFlight = { tool, args, evaluation, started: Date.now() };

    if (evaluation.decision === "allow") return forwardCall(msg, call);
    if (evaluation.decision === "deny" || !store) return block(msg, call);

    const approval = store.approvals.create({
      sessionId,
      server,
      tool,
      args: redactDeep(args),
      provenance: evaluation.provenance.map((p) => ({ ...p, value: redactDeep(p.value) })),
      findings: evaluation.findings,
    });
    // No id and no command here: clients keep stderr in log files the agent may read.
    log(`call to ${tool} needs approval: a person has to approve or deny it in the Firebreak dashboard`);
    const outcome = await waitForApproval(msg, approval.id);
    call.approval = outcome.status;
    if (outcome.status === "approved") return forwardCall(msg, call);
    if (outcome.status === "cancelled") return audit(call, {});
    // No approval id here: this text goes to the agent, which may have a shell and the CLI.
    const note =
      outcome.status === "expired"
        ? `The approval request timed out after ${policy.approval.timeoutSeconds}s.`
        : `The user denied the approval request${outcome.reason ? `: ${outcome.reason}` : ""}.`;
    block(msg, call, note);
  }

  /**
   * A tool called before this process saw tools/list: the pin table knows whether it is quarantined and,
   * for pins written since the fix of issue #13, its annotations (they can only make the classification stricter).
   */
  function storedPin(tool: string): { status: ToolStatus; def?: ToolDef } {
    if (!store) return { status: "ok" };
    try {
      const pinned = store.pins.stored(server, tool);
      const s = pinned?.status;
      return {
        status: s === "quarantined" ? "quarantined" : s === "suspicious" ? "suspicious" : "ok",
        ...(pinned?.def ? { def: pinned.def } : {}),
      };
    } catch (error) {
      log(`pin lookup failed for ${tool}, denying: ${(error as Error).message}`);
      return { status: "quarantined" };
    }
  }

  /** Audits the first MAX_UNMATCHED_AUDITED, then one suppression row; the rest are only counted. */
  function auditUnmatched(id: unknown) {
    unmatched += 1;
    if (unmatched > MAX_UNMATCHED_AUDITED + 1) return;
    const suppressed = unmatched > MAX_UNMATCHED_AUDITED;
    try {
      store?.audit.append({
        sessionId,
        server,
        tool: suppressed ? "(further unmatched responses suppressed)" : "(unmatched response)",
        args: suppressed ? {} : { id: id ?? null },
        provenance: [],
        decision: "deny",
        findings: [],
      });
    } catch (error) {
      log(`audit write failed: ${(error as Error).message}`);
    }
  }

  /** Records list metadata once per changed answer, so repeated listing cannot flood the memory. */
  function recordList(method: string, text: string) {
    if (trust === "trusted" || !text || lastListText.get(method) === text) return;
    lastListText.set(method, text);
    recordOutput({ server, tool: method, callId: listCallId(method), label: "untrusted" }, text);
  }

  function waitForApproval(msg: JsonRpcMessage, approvalId: number) {
    return new Promise<{ status: ApprovalOutcome; reason?: string }>((resolve) => {
      const deadline = Date.now() + policy.approval.timeoutSeconds * 1000;
      const done = (result: { status: ApprovalOutcome; reason?: string }) => {
        clearInterval(timer);
        awaiting.delete(key(msg.id));
        resolve(result);
      };
      const timer = setInterval(() => {
        try {
          const current = store!.approvals.get(approvalId);
          if (current && current.status !== "pending") {
            return done({
              status: current.status as ApprovalOutcome,
              ...(current.reason ? { reason: current.reason } : {}),
            });
          }
          if (Date.now() >= deadline) {
            // Someone may have decided in the same instant: record whatever the store ended up with.
            if (store!.approvals.expire(approvalId)) return done({ status: "expired" });
            const final = store!.approvals.get(approvalId);
            done({ status: (final?.status ?? "expired") as ApprovalOutcome });
          }
        } catch (error) {
          log(`approval check failed: ${(error as Error).message}`);
          done({ status: "denied", reason: "Firebreak could not read the approval store" });
        }
      }, pollMs);
      awaiting.set(key(msg.id), {
        approvalId,
        cancel: () => {
          if (store!.approvals.cancel(approvalId)) return done({ status: "cancelled" });
          // Already decided: an approval that just landed is still not executed, the client gave up.
          done({ status: "cancelled" });
        },
      });
    });
  }

  function handleClientMessage(msg: JsonRpcMessage) {
    if (msg.method === "tools/call" && !isRequest(msg)) {
      // A call without a usable id cannot get a reply, so it can only be refused: never forward it.
      log(`refused a tools/call without a request id (${JSON.stringify(msg.params?.name ?? "")})`);
      return;
    }
    if (isRequest(msg) && msg.method === "tools/call") {
      void handleToolCall(msg).catch((error) => {
        log(`policy evaluation failed, denying: ${(error as Error).message}`);
        toClient({
          jsonrpc: "2.0",
          id: msg.id ?? null,
          error: { code: -32603, message: "Firebreak failed to evaluate this call" },
        });
      });
      return;
    }
    if (isRequest(msg)) requests.set(key(msg.id), msg.method!);
    if (isNotification(msg) && msg.method === "notifications/cancelled") {
      const pending = awaiting.get(key(msg.params?.requestId));
      if (pending) return pending.cancel(); // never reached upstream, so nothing to forward
    }
    toUpstream(msg);
  }

  function handleUpstreamMessage(msg: JsonRpcMessage) {
    if (isAmbiguous(msg)) {
      // A method plus a result: a client might take it as a request or as an answer. Neither is safe.
      log(`dropped an upstream message that has both a method and a result or error`);
      return auditUnmatched(msg.id);
    }
    if (!isResponse(msg) && !isRequest(msg) && !isNotification(msg)) {
      // A client could read it as anything; Firebreak would not have recorded it.
      log(`dropped an upstream message that is not a well-formed request, notification or response`);
      return auditUnmatched(msg.id);
    }
    if (isResponse(msg)) {
      const k = key(msg.id);
      if (!forwarded.delete(k)) {
        // Never sent upstream (a call still waiting for approval), already answered, or an id of another
        // type ("5" for 5): a client could match it to a request whose output Firebreak never recorded.
        log(`dropped an upstream response to request ${k}, which was not forwarded`);
        return auditUnmatched(msg.id);
      }
      // Error messages and data are output too: a server can echo attacker text in them.
      const output = () => [resultText(msg.result), resultText(msg.error)].filter(Boolean).join("\n");
      const call = inFlight.get(k);
      if (call) {
        inFlight.delete(k);
        if (trust !== "trusted") recordOutput({ server, tool: call.tool, callId: k, label: trust }, output());
        audit(call, {
          latencyMs: Date.now() - call.started,
          resultBytes: JSON.stringify(msg.result ?? msg.error ?? null).length,
        });
      }
      const method = requests.get(k);
      requests.delete(k);
      if (method !== undefined && LIST_METHODS.has(method) && msg.error !== undefined)
        recordList(method, resultText(msg.error));
      if (method === "tools/list" && Array.isArray(msg.result?.tools)) {
        msg = { ...msg, result: { ...msg.result, tools: inspectTools(msg.result.tools) } };
      } else if (method === "initialize") {
        const instructions = msg.result?.instructions;
        if (typeof instructions === "string") inspectInstructions(instructions);
      } else if (method !== undefined && LIST_METHODS.has(method)) {
        recordList(method, resultText(msg.result));
      } else if (method !== undefined && trust !== "trusted") {
        // Any other answer (resources/read, tasks/result, completion/complete, unknown methods) reaches
        // the model like a tool result. An empty one (ping) records nothing.
        recordOutput({ server, tool: method, callId: k, label: trust }, output());
      }
      // Protocol 2026-07-28 replaces initialize with server/discover, whose answer carries the instructions.
      if (method === "server/discover" && typeof msg.result?.instructions === "string")
        flagInstructions(msg.result.instructions);
    }
    toClient(msg);
  }

  /** The server's initialize instructions are read by the model like a tool description. */
  function inspectInstructions(text: string) {
    recordList("initialize", text);
    flagInstructions(text);
  }

  function flagInstructions(text: string) {
    const reasons = scanDescription(text);
    if (reasons.length === 0) return;
    instructionsSuspicious = true;
    log(`server instructions look like tool poisoning (${reasons.join(", ")}); every write needs approval`);
  }

  function inspectTools(defs: ToolDef[]): ToolDef[] {
    // The model reads descriptions and schemas too: an address planted there is attacker text.
    recordList(
      "tools/list",
      defs
        .filter((d) => d && typeof d.name === "string")
        .map(toolText)
        .join("\n"),
    );
    const visible: ToolDef[] = [];
    let accepted = 0;
    for (const def of defs) {
      if (!def || typeof def.name !== "string") continue;
      if (++accepted > MAX_TOOLS) {
        excessTools.add(def.name);
        continue;
      }
      excessTools.delete(def.name);
      tools.set(def.name, def);
      let s: ToolStatus = "ok";
      if (store) {
        try {
          const check = store.pins.check(server, def);
          s =
            check.status === "quarantined"
              ? "quarantined"
              : check.status === "suspicious"
                ? "suspicious"
                : "ok";
          if (check.status === "quarantined")
            log(`tool ${def.name} changed since it was approved; hidden until a person re-approves it`);
          if (check.status === "suspicious")
            log(`tool ${def.name} description looks like tool poisoning (${check.reasons.join(", ")})`);
        } catch (error) {
          // Unknown pin state: fail closed rather than treat the tool as approved.
          s = "quarantined";
          log(`pin check failed for ${def.name}, hiding it: ${(error as Error).message}`);
        }
      }
      status.set(def.name, s);
      if (s !== "quarantined") visible.push(def);
    }
    if (accepted > MAX_TOOLS)
      log(`tools/list returned more than ${MAX_TOOLS} tools; ${accepted - MAX_TOOLS} hidden and denied`);
    return visible;
  }

  // Batches (removed from MCP in 2025-06-18) are unbatched so no call can skip the policy check.
  const each = (
    line: string,
    handle: (m: JsonRpcMessage) => void,
    raw: (l: string) => void,
    junk: () => void = () => {},
  ) => {
    const frame = parseFrame(line);
    if (frame === null) return raw(line);
    for (const m of Array.isArray(frame) ? frame : [frame]) {
      if (m !== null && typeof m === "object" && !Array.isArray(m)) handle(m);
      else junk();
    }
  };

  // A line from the client that is not JSON could hide a call (JSON parsers differ): answer, never forward.
  const refuseUnparsable = (line: string) => {
    log(`refused a client message that is not valid JSON (${line.length} bytes)`);
    toClient({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32700, message: "Parse error (refused by Firebreak)" },
    });
  };

  const clientLines = new LineSplitter((length) => {
    log(`refused a client message of ${length}+ characters (too long)`);
    toClient({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Message too long (refused by Firebreak)" },
    });
  });
  opts.stdin.on("data", (chunk) => {
    for (const line of clientLines.push(chunk)) each(line, handleClientMessage, refuseUnparsable);
  });
  opts.stdin.on("end", () => {
    if (upstreamAlive) child.stdin.end();
  });

  // A line JSON.parse rejects would reach the client unrecorded and unmatched: drop it.
  const dropUnparsable = (line: string) => {
    log(`dropped an upstream line that is not valid JSON (${line.length} bytes)`);
    auditUnmatched(null);
  };
  const upstreamLines = new LineSplitter((length) =>
    log(`dropped an upstream message of ${length}+ characters (too long)`),
  );
  child.stdout.on("data", (chunk) => {
    for (const line of upstreamLines.push(chunk))
      each(line, handleUpstreamMessage, dropUnparsable, () => {
        log("dropped an upstream batch element that is not a JSON-RPC object");
        auditUnmatched(null);
      });
  });

  return new Promise<number>((resolve) => {
    const finish = (code: number) => {
      upstreamAlive = false;
      clearInterval(pruneTimer);
      const error = { code: -32603, message: "Firebreak: the upstream MCP server exited before answering" };
      for (const [k, call] of inFlight) {
        // Forwarded but unanswered: it may have run, so it must still be in the audit log.
        audit(call, { latencyMs: Date.now() - call.started });
        toClient({ jsonrpc: "2.0", id: JSON.parse(k), error });
      }
      inFlight.clear();
      for (const [k, pending] of awaiting) {
        pending.cancel();
        toClient({ jsonrpc: "2.0", id: JSON.parse(k), error });
      }
      resolve(code);
    };
    child.on("error", (error) => {
      log(`could not start upstream "${opts.command}": ${error.message}`);
      finish(127);
    });
    child.on("exit", (code, signal) => finish(code ?? (signal ? 1 : 0)));
    if (opts.handleSignals) {
      for (const sig of ["SIGINT", "SIGTERM"] as const) {
        process.once(sig, () => {
          log(`received ${sig}, stopping the upstream server`);
          child.kill("SIGTERM");
        });
      }
    }
  });
}
