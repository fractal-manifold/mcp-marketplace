// Registry rules around WiFi, unreadable records and unknown devices, plus the
// [security] window. Mirror of Go pending_wifi_test.go / security_window_test.go
// and Python test_pending_wifi.py.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { load } from "../src/config.js";
import { NotFound, Registry, _testing } from "../src/registry/store.js";

const DEV = "ab12cd34";

function mk(t) {
  const dir = mkdtempSync(join(tmpdir(), "tmon-pw-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const r = new Registry(dir);
  r.register(DEV, { ..._testing.emptyPayload(), psk_hex: "ab".repeat(32), city: "Madrid" });
  return { r, dir };
}
const stage = (r, upd) => r.setPending(DEV, { ..._testing.emptyPayload(), ...upd });
function promote(r, v) {
  assert.equal(r.maybePromote(DEV, v, false), true);
  return r.load(DEV);
}

test("an applied WiFi network is not re-sent with later changes, and survives them", (t) => {
  const { r } = mk(t);
  let dev = stage(r, { wifi_ssid: "Office", wifi_pass: "officepass" });
  assert.equal(dev.pending.payload.wifi_ssid, "Office");
  dev = promote(r, dev.pending.payload.version);
  assert.equal(dev.active.payload.wifi_ssid, "Office");

  dev = stage(r, { city: "Paris" });
  assert.equal(dev.pending.payload.wifi_ssid, "");
  assert.equal(dev.pending.payload.wifi_pass, "");
  dev = promote(r, dev.pending.payload.version);
  assert.equal(dev.active.payload.city, "Paris");
  assert.equal(dev.active.payload.wifi_ssid, "Office");
});

test("a WiFi change the device has not taken yet survives a later amendment", (t) => {
  const { r } = mk(t);
  stage(r, { wifi_ssid: "Office", wifi_pass: "officepass" });
  const p = stage(r, { city: "Paris" }).pending.payload;
  assert.deepEqual([p.wifi_ssid, p.wifi_pass, p.city], ["Office", "officepass", "Paris"]);
});

test("an unchanged update stages no version while a WiFi network is active", (t) => {
  const { r } = mk(t);
  promote(r, stage(r, { wifi_ssid: "Office", wifi_pass: "officepass" }).pending.payload.version);
  assert.equal(stage(r, { city: "Madrid" }).pending, null);
});

test("the recorded WiFi network can be asked for again once the device has moved", (t) => {
  const { r } = mk(t);
  promote(r, stage(r, { wifi_ssid: "Home", wifi_pass: "homepass" }).pending.payload.version);
  const report = (...ssids) =>
    r.reportSettings(DEV, { wifi_known: ssids.map((ssid) => ({ ssid, verified: true, open: false })) });
  report("Home", "Office");
  assert.equal(stage(r, { wifi_ssid: "Home" }).pending, null);
  report("Office", "Home");
  assert.equal(stage(r, { wifi_ssid: "Home" }).pending?.payload.wifi_ssid, "Home");
});

test("looking up an unknown device creates no lock file", (t) => {
  const { r, dir } = mk(t);
  assert.throws(() => r.load("deadbeef"), NotFound);
  assert.throws(() => r.psksFor("deadbeef"), NotFound);
  assert.equal(existsSync(join(dir, "deadbeef.toml.lock")), false);
});

// @iarna/toml escapes only the FIRST control character of a string, so the
// second one went out raw and the file no longer parsed.
test("control characters round-trip through the record", (t) => {
  const { r } = mk(t);
  for (const ssid of ["a\x01b\x02c\x7f\x1f\"'\\\n\td", "\x01\"\x02", "plain \"quoted\"", "l1\nl2\x03\x04"]) {
    stage(r, { wifi_ssid: ssid, wifi_pass: "pw" });
    assert.equal(r.load(DEV).pending.payload.wifi_ssid, ssid);
    r.reportSettings(DEV, { wifi_known: [{ ssid, verified: true, open: false }] });
    assert.equal(r.load(DEV).active.wifiKnown[0].ssid, ssid);
  }
});

test("a save that would not load back is refused and leaves the file alone", (t) => {
  const { r, dir } = mk(t);
  const path = join(dir, `${DEV}.toml`);
  const before = readFileSync(path, "utf8");
  const dev = r.load(DEV);
  // A date the serialiser accepts and the parser does not.
  dev.active.lastSeen = { toISOString: () => "not-a-date", valueOf: () => 1 };
  assert.throws(() => r._saveLocked(dev));
  assert.equal(readFileSync(path, "utf8"), before);
  assert.equal(existsSync(path + ".tmp"), false);
});

for (const [skew, ttl, wantSkew, wantTTL] of [
  [60, 300, 60, 300], [60, 30, 60, 120], [600, 300, 600, 1200],
  [0, 300, 60, 300], [-5, 0, 60, 300], [60, -1, 60, 300],
]) {
  test(`nonce ttl covers the timestamp window: skew=${skew} ttl=${ttl}`, (t) => {
    const dir = mkdtempSync(join(tmpdir(), "tmon-sec-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const p = join(dir, "c.toml");
    writeFileSync(p, `[auth]\npsk_passphrase = "long-enough-secret"\n\n[security]\nmax_timestamp_skew_seconds = ${skew}\nnonce_cache_ttl_seconds = ${ttl}\n`);
    const { security } = load(p);
    assert.deepEqual([security.max_timestamp_skew_seconds, security.nonce_cache_ttl_seconds], [wantSkew, wantTTL]);
  });
}
