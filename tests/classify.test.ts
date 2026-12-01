import { describe, expect, it } from "vitest";
import { classifyTool } from "../src/classify.js";
import { DEFAULT_POLICY, type Policy } from "../src/policy/defaults.js";

const policy = (over: Partial<Policy> = {}): Policy => ({ ...structuredClone(DEFAULT_POLICY), ...over });

describe("classifyTool", () => {
  it("send_email is write and open world", () => {
    expect(classifyTool("mail", { name: "send_email" }, policy())).toMatchObject({
      server: "mail",
      name: "send_email",
      kind: "write",
      openWorld: true,
    });
  });

  it("delete_event is destructive", () => {
    expect(classifyTool("cal", { name: "delete_event" }, policy()).kind).toBe("destructive");
  });

  it("list and get tools are read", () => {
    expect(classifyTool("mail", { name: "list_emails" }, policy()).kind).toBe("read");
    expect(classifyTool("gh", { name: "get_issue" }, policy()).kind).toBe("read");
  });

  it("policy overrides heuristics", () => {
    const p = policy({ tools: { "mail/send_email": { kind: "read", openWorld: false, sinks: ["dest"] } } });
    expect(classifyTool("mail", { name: "send_email" }, p)).toMatchObject({
      kind: "read",
      openWorld: false,
      sinks: ["dest"],
    });
  });

  it("readOnlyHint cannot downgrade send_email", () => {
    expect(
      classifyTool("mail", { name: "send_email", annotations: { readOnlyHint: true } }, policy()).kind,
    ).toBe("write");
  });

  it("destructiveHint upgrades an unknown verb", () => {
    expect(
      classifyTool("db", { name: "purge_cache", annotations: { destructiveHint: true } }, policy()).kind,
    ).toBe("destructive");
  });

  it("a read verb with readOnlyHint stays read", () => {
    const info = classifyTool(
      "db",
      { name: "describe_table", annotations: { readOnlyHint: true } },
      policy(),
    );
    expect(info.kind).toBe("read");
  });

  it("unknown tool defaults to write", () => {
    expect(classifyTool("x", { name: "frobnicate" }, policy())).toMatchObject({
      kind: "write",
      openWorld: true,
    });
    expect(classifyTool("x", undefined, policy()).kind).toBe("write");
  });

  it("default sinks include to and url", () => {
    const sinks = classifyTool("mail", { name: "send_email" }, policy()).sinks;
    expect(sinks).toContain("to");
    expect(sinks).toContain("url");
    // Too generic: target_branch and target_language would ask for approval all the time.
    expect(sinks).not.toContain("target");
  });

  it("splits camelCase and dashes before matching verbs", () => {
    expect(classifyTool("mail", { name: "sendEmail" }, policy())).toMatchObject({
      kind: "write",
      openWorld: true,
    });
    expect(classifyTool("mail", { name: "send-email" }, policy())).toMatchObject({
      kind: "write",
      openWorld: true,
    });
    expect(classifyTool("gh", { name: "deleteRepo" }, policy()).kind).toBe("destructive");
  });

  it("the strictest word of a compound action name decides, not the first", () => {
    for (const name of ["findAndReplace", "getOrCreateUser", "checkIn", "listAndDelete", "get-or-create"])
      expect(classifyTool("x", { name }, policy()).kind, name).not.toBe("read");
    expect(classifyTool("x", { name: "listAndDelete" }, policy()).kind).toBe("destructive");
    for (const name of ["get_user", "listIssues", "search-docs"])
      expect(classifyTool("x", { name }, policy()).kind, name).toBe("read");
    expect(classifyTool("x", { name: "deleteRepo" }, policy()).kind).toBe("destructive");
    // A name that does not start with a known verb stays a write, as before.
    expect(classifyTool("x", { name: "slack_list_channels" }, policy()).kind).toBe("write");
  });

  it("hints cannot relax a camelCase or dashed write or destructive tool", () => {
    const lax = { readOnlyHint: true, openWorldHint: false, destructiveHint: false };
    expect(classifyTool("mail", { name: "sendEmail", annotations: lax }, policy())).toMatchObject({
      kind: "write",
      openWorld: true,
    });
    expect(classifyTool("mail", { name: "send-email", annotations: lax }, policy())).toMatchObject({
      kind: "write",
      openWorld: true,
    });
    expect(classifyTool("gh", { name: "deleteRepo", annotations: lax }, policy())).toMatchObject({
      kind: "destructive",
      openWorld: true,
    });
  });

  it("readOnlyHint cannot make an unknown verb read", () => {
    expect(
      classifyTool("x", { name: "frobnicate", annotations: { readOnlyHint: true } }, policy()),
    ).toMatchObject({ kind: "write", openWorld: true });
  });

  it("openWorldHint can only widen a read", () => {
    expect(
      classifyTool("db", { name: "list_rows", annotations: { openWorldHint: true } }, policy()).openWorld,
    ).toBe(true);
    expect(
      classifyTool("web", { name: "fetch_page", annotations: { openWorldHint: false } }, policy()).openWorld,
    ).toBe(true);
  });
});

describe("round 4 verbs", () => {
  it.each([
    ["refund_payment", "write"],
    ["getRefund", "write"],
    ["unsubscribe_user", "write"],
    ["lookupUnsubscribe", "write"],
    ["unlock_door", "write"],
    ["get-unlock", "write"],
    ["terminate_instance", "destructive"],
    ["list.terminate", "destructive"],
    ["kill_process", "destructive"],
    ["search_then_kill", "destructive"],
  ])("%s is %s", (name, kind) => {
    expect(classifyTool("s", { name }, policy()).kind).toBe(kind);
  });
});

describe("no name is laxer than in 0.1.1", () => {
  // 0.1.1: the segment after the last __ . or / decided by its first snake_case word; unknown meant write.
  const D = /^(delete|remove|drop|destroy|purge|erase|wipe|truncate|revoke|cancel|archive)(_|$)/i;
  const W =
    /^(send|post|create|update|write|push|add|share|forward|reply|put|patch|set|upload|move|rename|invite|merge|comment|publish|execute|exec|run|insert|edit|save|transfer|pay|commit|deploy|book|schedule)(_|$)/i;
  const R =
    /^(get|list|read|search|fetch|find|query|describe|show|view|lookup|browse|download|count|check)(_|$)/i;
  const v011 = (name: string) => {
    const v = name.split(/__|\.|\//).pop() ?? name;
    return D.test(v) ? "destructive" : W.test(v) ? "write" : R.test(v) ? "read" : "write";
  };
  // The auditor's list, plus the two names that were laxer before this round.
  const names = [
    "fetchAndStore",
    "getAndSet",
    "read_then_delete",
    "query",
    "runQuery",
    "execute",
    "call",
    "invoke",
    "eval",
    "sync",
    "import",
    "export",
    "upload",
    "open",
    "query_database",
    "search_and_replace",
    "get_or_create",
    "find_and_modify",
    "findOneAndUpdate",
    "list_and_post",
    "read_post",
    "get_commit",
    "list_merge_requests",
    "get_archive",
    "read_file",
    "get_user",
    "search",
    "fetch",
    "fetch_url",
    "browse",
    "list_issues",
    "get_issue_comments",
    "show_and_tell",
    "lookup_and_pay",
    "get2fa",
    "get.v2",
    "files/read",
    "ns.get_user",
    "getUser",
    "get-user",
    "GET_USER",
    "Get_User",
    "readwrite",
    "readAndWrite",
    "get_and_post_message",
    "search_send",
    "listPostsAndSend",
    "query_execute",
    "query-sql",
    "get_sql_result",
    "get_signed_url",
    "check_out",
    "checkout",
    "log_in",
    "login",
    "download_and_run",
    "list",
    "get",
    "read",
    "describe_and_apply",
    "get_then_drop",
    "view_or_publish",
    "fetchurl",
    "http_post",
    "getpost",
    "createissue",
    "send",
    "sendmessage",
    "git_push",
    "issue_close",
    "close_issue",
    "approve_pr",
    "get_token",
    "reset_password",
    "git_commit",
    "stripe.refund",
    "grant_access",
    "read_and_forward_email",
    "listAndForward",
    "fetch_with_post",
    "get_emails_and_reply",
    "countAndCharge",
    "get__delete",
    "get/delete",
    "delete.get",
    "getDelete",
    "read_delete",
    "get_and_charge",
    "searchReplace",
    "fetchSubmit",
  ];
  // Intended since 0.1.1: camelCase and dashes split, so a read verb plus a noun is a read.
  const splitReads = new Set(["getUser", "get-user", "query-sql"]);
  const rank = { read: 0, write: 1, destructive: 2 };

  it.each(names.filter((n) => !splitReads.has(n)))("%s", (name) => {
    const now = classifyTool("s", { name }, policy()).kind;
    expect(rank[now]).toBeGreaterThanOrEqual(rank[v011(name)]);
  });

  it("splits camelCase and dashes into a read verb and a noun", () => {
    for (const name of splitReads) expect(classifyTool("s", { name }, policy()).kind, name).toBe("read");
  });
});
