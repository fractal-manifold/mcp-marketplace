// The whole Claude aggregation over compat/vectors/spend_records.json, the
// file the go and py suites read too. TZ is set before any Date exists.
process.env.TZ = "Europe/Madrid";

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { ProviderSpend, claudeRecords } from "../src/spend.js";
import { Pricing, PriceTable } from "../src/pricing.js";

function findCompat(rel) {
  let dir = dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 12; i++) {
    const c = join(dir, "compat", rel);
    if (existsSync(c)) return c;
    if (dirname(dir) === dir) break;
    dir = dirname(dir);
  }
  return null;
}
const path = findCompat("vectors/spend_records.json");
const data = path ? JSON.parse(readFileSync(path, "utf8")) : { cases: [] };
const pricing = { table: async () => new PriceTable({}, "none", false) };

test("spend record vectors", { skip: path ? false : "standalone checkout" }, async (t) => {
  assert.ok(data.cases.length > 0);
  assert.equal(data.timezone, process.env.TZ);
  for (const c of data.cases) {
    await t.test(c.note, async () => {
      const root = mkdtempSync(join(tmpdir(), "tmon-spend-"));
      try {
        for (const [name, f] of Object.entries(c.files)) {
          const p = join(root, name);
          mkdirSync(dirname(p), { recursive: true });
          writeFileSync(p, f.lines.join("\n") + "\n");
          if (f.mtime_unix) utimesSync(p, f.mtime_unix, f.mtime_unix);
        }
        const ps = new ProviderSpend("claude", {
          root, fileMatch: (n) => n.endsWith(".jsonl"), parse: claudeRecords, hasSub: () => false, pricing,
        });
        for (let pass = 1; pass <= 2; pass++) { // second pass: per-file cache
          const s = await ps.fetch(c.now_unix * 1000);
          assert.deepEqual(
            { today_tokens: s.today_tokens, week_tokens: s.week_tokens, month_tokens: s.month_tokens,
              models: s.models.map(({ label, usd, ...r }) => r) },
            c.expected, `pass ${pass}`);
        }
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });
  }
});

test("a failed price download is retried after 10 minutes, not after the TTL", async () => {
  let calls = 0, up = false;
  const fetchImpl = async () => {
    calls++;
    if (!up) return { status: 502 };
    return { status: 200, json: async () => ({ "claude-x": { input_cost_per_token: 1e-6, output_cost_per_token: 2e-6 } }) };
  };
  const p = new Pricing({ url: "http://x", cachePath: "", ttlHours: 24, fetchImpl });
  const t0 = 1_800_000_000_000, min = 60_000;
  assert.equal((await p.table(t0)).source, "fallback");
  up = true;
  assert.equal((await p.table(t0 + 5 * min)).source, "fallback");
  assert.equal(calls, 1);
  assert.equal((await p.table(t0 + 11 * min)).source, "litellm");
  await p.table(t0 + 180 * min);
  assert.equal(calls, 2);
});
