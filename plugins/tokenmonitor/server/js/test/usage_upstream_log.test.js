// Upstream failures must leave a trace: one line when they start, one when
// they stop. Same rule as the Go and Python caches.
import test from "node:test";
import assert from "node:assert/strict";
import { Cache, RateLimited, Transport } from "../src/usage.js";

test("upstream failures are logged once, and so is the recovery", async () => {
  let fail = true;
  const c = new Cache(30, { x: { fetch: async () => { if (fail) throw new RateLimited(600); return {}; } } });
  let now = 1_700_000_000_000;
  c.now = () => now;
  const lines = [];
  c.logger = { warn: (l) => lines.push(l), info: (l) => lines.push(l) };
  for (let i = 0; i < 3; i++) {
    await c.get("x").catch(() => {});
    now += 601_000;
  }
  assert.equal(lines.length, 1);
  assert.match(lines[0], /x.*600s/);
  fail = false;
  await c.get("x");
  now += 31_000;
  await c.get("x");
  assert.equal(lines.length, 2);
  assert.match(lines[1], /ok again/);
});

test("the same kind of failure with a different text is not a new one", async () => {
  let n = 0;
  const c = new Cache(30, { x: { fetch: async () => { throw new Transport(`port ${n++}`); } } });
  const lines = [];
  c.logger = { warn: (l) => lines.push(l), info: (l) => lines.push(l) };
  for (let i = 0; i < 3; i++) await c.get("x").catch(() => {});
  assert.equal(n, 3);
  assert.equal(lines.length, 1);
});
