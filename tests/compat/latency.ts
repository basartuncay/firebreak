/**
 * Added latency of `firebreak wrap` per tool call, measured, not asserted. Run inside the container:
 *   npx tsx tests/compat/latency.ts
 * Per server: one direct and one wrapped session, 20 warm-up calls each, then 200 benign calls alternating
 * direct and wrapped, so each pair runs under the same load. Reports the medians and p95s, and the median
 * and p95 of the per-pair difference (wrapped minus direct).
 */
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { server } from "./servers.js";
import { newCtx, newGateway, open } from "./session.js";

const N = 200;
const WARMUP = 20;

const CALLS: Record<string, (dir: string) => { name: string; arguments: Record<string, unknown> }> = {
  filesystem: (dir) => ({ name: "read_text_file", arguments: { path: join(dir, "hello.txt") } }),
  memory: () => ({ name: "read_graph", arguments: {} }),
  everything: () => ({ name: "get-sum", arguments: { a: 2, b: 3 } }),
};

const quantile = (xs: number[], q: number) => {
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor(q * s.length))]!;
};
const ms = (x: number) => x.toFixed(2);

console.log(
  "| Server | Call | Direct median | Direct p95 | Wrapped median | Wrapped p95 | Added median | Added p95 |",
);
console.log("| --- | --- | --- | --- | --- | --- | --- | --- |");
for (const [id, make] of Object.entries(CALLS)) {
  const s = server(id);
  const ctx = newCtx(s);
  writeFileSync(join(ctx.dir, "hello.txt"), "hello from the latency run\n");
  const direct = await open(s, ctx);
  const wrapped = await open(s, ctx, newGateway());
  const call = make(ctx.dir);
  const time = async (session: typeof direct) => {
    const t = performance.now();
    const res = await session.client.callTool(call);
    if (res.isError) throw new Error(`${id}: ${JSON.stringify(res.content)}`);
    return performance.now() - t;
  };
  for (let i = 0; i < WARMUP; i++) {
    await time(direct);
    await time(wrapped);
  }
  const d: number[] = [];
  const w: number[] = [];
  for (let i = 0; i < N; i++) {
    // Alternate which side goes first, so neither always runs right after the other.
    if (i % 2 === 0) {
      d.push(await time(direct));
      w.push(await time(wrapped));
    } else {
      w.push(await time(wrapped));
      d.push(await time(direct));
    }
  }
  await direct.close();
  await wrapped.close();
  const added = d.map((x, i) => w[i]! - x);
  console.log(
    `| ${id} ${s.version} | ${call.name} | ${ms(quantile(d, 0.5))} | ${ms(quantile(d, 0.95))} | ${ms(quantile(w, 0.5))} | ${ms(quantile(w, 0.95))} | ${ms(quantile(added, 0.5))} | ${ms(quantile(added, 0.95))} |`,
  );
}
