import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { classifyTool, type ToolDef } from "../../src/classify.js";
import { DEFAULT_POLICY } from "../../src/policy/defaults.js";
import { pathWords } from "../../src/policy/engine.js";
import { COMPAT_DIR, SERVERS } from "./servers.js";
import { newCtx, newGateway, open, type Session } from "./session.js";

/** What a client sees right after connecting: the handshake answer and every list the server offers. */
async function snapshot(session: Session) {
  const caps = session.client.getServerCapabilities() ?? {};
  const lists: Record<string, unknown> = {};
  const attempt = async (key: string, fn: () => Promise<unknown>) => {
    try {
      await fn();
    } catch (error) {
      lists[`${key}:error`] = String((error as Error).message);
    }
  };
  await attempt("tools/list", () => session.client.listTools());
  if (caps.resources) {
    await attempt("resources/list", () => session.client.listResources());
    await attempt("resources/templates/list", () => session.client.listResourceTemplates());
  }
  if (caps.prompts) await attempt("prompts/list", () => session.client.listPrompts());
  for (const [method, answer] of session.answers) lists[method] = answer;
  return lists;
}

/** Argument names Firebreak treats as destinations for this tool (the value-based check comes on top). */
const sinkArgs = (def: ToolDef, sinks: string[]): string[] => {
  const props = Object.keys((def.inputSchema as any)?.properties ?? {});
  return props.filter((p) => pathWords(p).some((w) => sinks.includes(w)));
};

const reportDir = join(COMPAT_DIR, "report");

describe.each(SERVERS.filter((s) => !s.skipped).map((s) => [`${s.id} ${s.version}`, s] as const))(
  "%s",
  (_, s) => {
    it("is transparent: handshake and lists are identical directly and through firebreak wrap", async () => {
      const ctx = newCtx(s);
      const direct = await open(s, ctx);
      const plain = await snapshot(direct);
      await direct.close();

      const gateway = newGateway();
      const wrapped = await open(s, ctx, gateway);
      const through = await snapshot(wrapped);
      await wrapped.close();

      const tools: ToolDef[] = (plain["tools/list"] as any)?.tools ?? [];
      const classification = tools.map((def) => {
        const info = classifyTool(s.id, def, DEFAULT_POLICY);
        return {
          name: def.name,
          kind: info.kind,
          openWorld: info.openWorld,
          sinkArgs: sinkArgs(def, info.sinks),
          annotations: def.annotations ?? null,
          description: def.description ?? "",
          args: Object.keys((def.inputSchema as any)?.properties ?? {}),
        };
      });
      mkdirSync(reportDir, { recursive: true });
      writeFileSync(
        join(reportDir, `${s.id}.json`),
        JSON.stringify({ server: s.id, version: s.version, plain, through, classification }, null, 2),
      );

      expect(Object.keys(plain)).toContain("initialize");
      expect(through).toEqual(plain);
      // Nothing the server sent was dropped or refused on the way (src/proxy.ts logs every such case).
      expect(wrapped.stderr()).not.toMatch(/\[firebreak:[^\]]+\] (dropped|refused)/);
    });
  },
);
