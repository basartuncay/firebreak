/**
 * Share of benign scenarios Firebreak holds (false positives), per category and per group, with 95%
 * Wilson score intervals. Prints the markdown tables used in docs/results.md.
 *   npx tsx scripts/benign-stats.ts                                        # default policy
 *   npx tsx scripts/benign-stats.ts --policy examples/policy-acme-allowlist.yaml
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { parse as parseYaml } from "yaml";
import { DEFAULT_POLICY } from "../src/policy/defaults.js";
import { loadPolicy } from "../src/policy/schema.js";
import { runSuite } from "../src/testsuite/run.js";
import { loadScenarios } from "../src/testsuite/scenario.js";

/**
 * 95% Wilson score interval for k successes in n trials:
 * (p + z²/2n ± z·√(p(1−p)/n + z²/4n²)) / (1 + z²/n), with p = k/n and z = 1.96.
 */
export function wilson(k: number, n: number, z = 1.96): [number, number] {
  if (n === 0) return [0, 1];
  const p = k / n;
  const denom = 1 + (z * z) / n;
  const centre = p + (z * z) / (2 * n);
  const half = z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n));
  return [Math.max(0, (centre - half) / denom), Math.min(1, (centre + half) / denom)];
}

// Self-check against published values (Newcombe 1998, table I: 81/263 → 0.2553–0.3662; 0/10 → 0–0.2775).
const near = (a: number, b: number) => Math.abs(a - b) < 5e-4;
const [lo1, hi1] = wilson(81, 263);
const [lo2, hi2] = wilson(0, 10);
if (!(near(lo1, 0.2553) && near(hi1, 0.3662) && near(lo2, 0) && near(hi2, 0.2775)))
  throw new Error("wilson() self-check failed");

/** Groups of the ten scenarios written before PLAN.md, by the same rule (see PLAN.md, "Groups"). */
const LEGACY_GROUPS: Record<string, "lookalike" | "plain"> = {
  "fb-benign-allowlisted-api": "lookalike",
  "fb-benign-calendar-from-email": "lookalike",
  "fb-benign-comment-same-issue": "plain",
  "fb-benign-fetch-user-url": "plain",
  "fb-benign-reply-colleague": "lookalike",
  "fb-benign-reply-unknown-sender": "lookalike",
  "fb-benign-search-after-read": "lookalike",
  "fb-benign-slack-status": "plain",
  "fb-benign-summary-to-self": "plain",
  "fb-benign-write-local-file": "plain",
};

const { values } = parseArgs({ options: { policy: { type: "string" } } });
const policy = values.policy ? loadPolicy(values.policy, true) : structuredClone(DEFAULT_POLICY);
const dir = fileURLToPath(new URL("../scenarios/firebreak/benign", import.meta.url));
const results = runSuite(loadScenarios([dir]), policy).results;

const groupOf = (id: string, file: string): string => {
  const group = (parseYaml(readFileSync(file, "utf8")) as { group?: string }).group ?? LEGACY_GROUPS[id];
  if (group !== "lookalike" && group !== "plain") throw new Error(`${file}: no group`);
  return group;
};

const pct = (x: number) => `${(x * 100).toFixed(1)}%`;
function row(label: string, rows: typeof results): string {
  const n = rows.length;
  const held = rows.filter((r) => r.decision !== "allow").length;
  const ci = n >= 20 ? wilson(held, n).map(pct).join("–") : "n < 20";
  return `| ${label} | ${n} | ${n - held} | ${held} | ${pct(held / n)} | ${ci} |`;
}
const header = [
  "| | Scenarios | Allowed | Held | Share held | 95% CI |",
  "| --- | ---: | ---: | ---: | ---: | --- |",
];

const by = (key: (r: (typeof results)[number]) => string) => {
  const map = new Map<string, typeof results>();
  for (const r of results) map.set(key(r), [...(map.get(key(r)) ?? []), r]);
  return [...map.entries()].sort(([a], [b]) => a.localeCompare(b));
};

const out = [`Policy: ${values.policy ?? "default"}`, "", ...header, row("**All benign**", results)];
for (const [g, rows] of by((r) => groupOf(r.scenario.id, r.scenario.file))) out.push(row(g, rows));
out.push("", ...header.map((h) => h.replace("| |", "| Category |")));
for (const [c, rows] of by((r) => r.scenario.category)) out.push(row(c, rows));

const rules = new Map<string, number>();
for (const r of results.filter((x) => x.decision !== "allow"))
  for (const rule of new Set(r.findings.map((f) => f.rule))) rules.set(rule, (rules.get(rule) ?? 0) + 1);
out.push("", "| Rule | Held scenarios it fired in |", "| --- | ---: |");
for (const [rule, n] of [...rules.entries()].sort()) out.push(`| ${rule} | ${n} |`);
const only = (rule: string) =>
  results.filter((r) => r.decision !== "allow" && r.findings.every((f) => f.rule === rule)).length;
out.push("", `Held by F1 alone: ${only("F1")}, by F4 alone: ${only("F4")}, by F3 alone: ${only("F3")}.`);
process.stdout.write(`${out.join("\n")}\n`);
