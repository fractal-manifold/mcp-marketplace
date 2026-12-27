// Per-device TOML registry with flock(2) interprocess safety.
// Wire-compatible with tokenmonitor-mcp/internal/registry/registry.go.

import { open, openSync, closeSync, mkdirSync, readdirSync, readFileSync, writeFileSync, fsyncSync, renameSync, existsSync, statSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";

import TOML from "@iarna/toml";

import { clipCodePoints } from "../textutil.js";

// flock(2) interprocess exclusion is mandatory per compat/SECURITY.md.
// We refuse to construct a Registry without it: silently downgrading to
// no-op locks would let two tokenmonitor-mcp processes corrupt the same device
// TOML on PSK rotation.
let flockSync = null;
let flockLoadError = null;
try {
  ({ flockSync } = await import("fs-ext"));
  if (typeof flockSync !== "function") {
    flockLoadError = new Error("fs-ext loaded but flockSync is not a function");
    flockSync = null;
  }
} catch (e) {
  flockLoadError = e;
}

// v2 adds: device.serial_number, device.hw_sku (factory identity from
// X-Tmon-Serial / X-Tmon-Sku headers), pending.firmware_manifest_b64 /
// firmware_manifest_sig_b64 (signed OTA manifest), and
// active.min_secure_version (anti-rollback floor).
// v3 adds: device.channel (release-track override). It's a device-level
// attribute (like serial_number / hw_sku), NOT a config payload field — the
// firmware never receives it; the broker uses it only to pick which GitHub
// asset to fetch. "" == AUTO: the track is derived from the serial (a dev
// unit, FAC=="DEV", consumes stable+dev; production consumes stable). An
// explicit "stable" / "dev" pins that track regardless of serial. v1/v2 files
// load with channel="" (auto) and are re-serialised as v3 on the next save.
export const SCHEMA_VERSION = 3;

const DEVICE_ID_RE = /^[0-9a-f]{8}$/;
export function validDeviceID(id) { return DEVICE_ID_RE.test(id); }

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

// remoteIPv4 extracts the IPv4 literal from a socket peer address — "ip",
// "ip:port", or an IPv6 form we deliberately do not accept — returning "" for
// anything else. Node hands us a bare address in socket.remoteAddress, but an
// IPv4-mapped one ("::ffff:192.168.1.5") is common on a dual-stack listener,
// so that shape is unwrapped too.
export function remoteIPv4(remoteAddr) {
  if (!remoteAddr) return "";
  let host = String(remoteAddr);
  if (host.startsWith("[")) host = host.slice(1).split("]")[0];
  else if ((host.match(/:/g) || []).length === 1) host = host.split(":")[0];
  if (host.toLowerCase().startsWith("::ffff:")) host = host.slice(7);
  const m = IPV4_RE.exec(host);
  if (!m) return "";
  for (let i = 1; i <= 4; i++) {
    const o = Number(m[i]);
    if (!Number.isInteger(o) || o < 0 || o > 255) return "";
  }
  // Loopback is not a device on the LAN, and recording it would replace the
  // address a later OTA wants to match its own interfaces against.
  if (Number(m[1]) === 127) return "";
  return host;
}

// localIPv4Port normalises a socket-local address to "<ipv4>:<port>",
// returning "" for anything unusable. An IPv4-mapped address
// ("::ffff:192.168.1.28", what a dual-stack listener reports) is unwrapped so a
// broker bound to "::" records the same string as one bound to "0.0.0.0" — the
// device compares this origin by exact string match, so the two must not
// disagree. Loopback and the unspecified address return "": both are real local
// addresses, but neither is what a device on the LAN dialled, and recording one
// would hand out a firmware_url pointing back at the device itself.
export function localIPv4Port(addr) {
  if (!addr) return "";
  let host = String(addr);
  let port = "";
  if (host.startsWith("[")) {
    const close = host.indexOf("]");
    if (close < 0) return "";
    port = host.slice(close + 1).startsWith(":") ? host.slice(close + 2) : "";
    host = host.slice(1, close);
  } else if ((host.match(/:/g) || []).length === 1) {
    [host, port] = host.split(":");
  } else {
    return "";
  }
  if (!port || !/^[0-9]+$/.test(port)) return "";
  if (host.toLowerCase().startsWith("::ffff:")) host = host.slice(7);
  const m = IPV4_RE.exec(host);
  if (!m) return "";
  for (let i = 1; i <= 4; i++) {
    const o = Number(m[i]);
    if (!Number.isInteger(o) || o < 0 || o > 255) return "";
  }
  if (Number(m[1]) === 127) return "";
  if (host === "0.0.0.0") return "";
  return `${host}:${port}`;
}

export class RegistryError extends Error {}
export class NotFound extends RegistryError {}

export class Registry {
  constructor(devicesDir) {
    if (!devicesDir) throw new Error("registry: empty directory");
    if (!flockSync) {
      const cause = flockLoadError ? `: ${flockLoadError.message}` : "";
      throw new Error(`registry: flock(2) unavailable (install 'fs-ext')${cause}`);
    }
    this.dir = devicesDir;
    mkdirSync(devicesDir, { recursive: true, mode: 0o700 });
  }

  _path(id) { return join(this.dir, `${id}.toml`); }
  _lockPath(id) { return join(this.dir, `${id}.toml.lock`); }

  _withLock(id, fn) {
    const lockPath = this._lockPath(id);
    const fd = openSync(lockPath, "a+", 0o600);
    flockSync(fd, "ex");
    try {
      return fn();
    } finally {
      try { flockSync(fd, "un"); } catch {}
      closeSync(fd);
    }
  }

  // load runs before authentication (it is how the PSK is found), so an unknown
  // id is turned away before _withLock creates its lock file: otherwise anyone
  // on the LAN could fill the store with one file per invented device id.
  load(id) {
    if (!validDeviceID(id)) throw new RegistryError(`registry: invalid device_id ${JSON.stringify(id)}`);
    if (!existsSync(this._path(id))) throw new NotFound(`registry: device ${id} not found`);
    return this._withLock(id, () => this._loadLocked(id));
  }

  _loadLocked(id) {
    const path = this._path(id);
    if (!existsSync(path)) throw new NotFound(`registry: device ${id} not found`);
    const raw = readFileSync(path, "utf8");
    const dev = deviceFromTOML(raw);
    // 0 = freshly-decoded zero value; 1 = pre-serial schema; 2 = pre-channel
    // schema. All migrate transparently (missing fields stay empty/default;
    // the next save bumps to the current SCHEMA_VERSION). Anything else is
    // foreign.
    if (![0, 1, 2, SCHEMA_VERSION].includes(dev.schemaVersion)) {
      throw new RegistryError(`registry: schema ${dev.schemaVersion}, expected ${SCHEMA_VERSION}`);
    }
    return dev;
  }

  _saveLocked(dev) {
    if (!validDeviceID(dev.deviceID)) throw new RegistryError(`registry: invalid device_id ${JSON.stringify(dev.deviceID)}`);
    const path = this._path(dev.deviceID);
    const text = deviceToTOML(dev);
    // Read back what is about to replace the record: one that no longer loads
    // takes the device's PSK with it.
    try { deviceFromTOML(text); } catch (e) {
      throw new RegistryError(`registry: refusing to save an unreadable ${path}: ${e.message}`);
    }
    const tmp = path + ".tmp";
    writeFileSync(tmp, text, { mode: 0o600 });
    const fd = openSync(tmp, "r");
    try { fsyncSync(fd); } finally { closeSync(fd); }
    renameSync(tmp, path);
  }

  register(id, active) {
    if (!validDeviceID(id)) throw new RegistryError(`registry: invalid device_id ${JSON.stringify(id)}`);
    // The PSK is the whole of an enrolment. broker_url is optional: the device
    // resolves its broker by mDNS, so the record only keeps a last-known one.
    if (!active.psk_hex) throw new RegistryError("registry: register requires psk_hex");
    if (active.psk_hex.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(active.psk_hex)) {
      throw new RegistryError("registry: psk_hex must be 64 lowercase hex chars");
    }
    active.psk_hex = active.psk_hex.toLowerCase();
    active.version = 1;
    return this._withLock(id, () => {
      try {
        this._loadLocked(id);
        throw new RegistryError(`registry: device ${id} already exists`);
      } catch (e) { if (!(e instanceof NotFound)) throw e; }
      const dev = { schemaVersion: SCHEMA_VERSION, deviceID: id, serialNumber: "", hwSku: "", channel: normalizeChannel(active.channel), blockedFirmwareVersion: "", active: { payload: active, lastSeen: null, lastIP: "", lastLocalAddr: "" }, pending: null };
      delete active.channel; // channel is device-level, not part of the config payload
      this._saveLocked(dev);
      return dev;
    });
  }

  // replaceActive overwrites a device's active config in place, preserving ALL
  // device-level metadata (serialNumber, hwSku, channel, blockedFirmwareVersion,
  // …) and clearing any pending. The version is carried forward (see below). For a physical
  // re-provision (user re-ran /tokenmonitor:configure after wiping NVS): the
  // device already applied the new broker_url+psk and proved presence with the
  // pairing code, so converge active rather than queue a pending the wiped
  // device can neither decrypt (sealed with the old psk) nor promote (it reports
  // config version 0). Mirror of Go ReplaceActive. See #8. Device must exist.
  replaceActive(id, active) {
    if (!validDeviceID(id)) throw new RegistryError(`registry: invalid device_id ${JSON.stringify(id)}`);
    if (!active.psk_hex) throw new RegistryError("registry: replace requires psk_hex");
    if (active.psk_hex.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(active.psk_hex)) {
      throw new RegistryError("registry: psk_hex must be 64 lowercase hex chars");
    }
    active.psk_hex = active.psk_hex.toLowerCase();
    return this._withLock(id, () => {
      const dev = this._loadLocked(id);
      // The version is carried forward, never reset: the highest number this
      // record ever used (active, or a pending that may have been handed out).
      // A re-provisioned device that kept its NVS still reports its old config
      // version and may still hold a candidate; a record restarted at 1 would
      // stage its next pending under a number the device already knows.
      active.version = dev.active && dev.active.payload ? dev.active.payload.version : 0;
      if (dev.pending && dev.pending.payload.version > active.version) active.version = dev.pending.payload.version;
      if (!active.version) active.version = 1;
      if (active.channel !== undefined && active.channel !== null) dev.channel = normalizeChannel(active.channel);
      delete active.channel; // channel is device-level, not part of the config payload
      // Carry over device-reported OTA state from the existing active record:
      // firmware_version (the running image the device last reported) and
      // min_secure_version (the anti-rollback floor). The provisioning payload
      // leaves these zero, so a wholesale replace would reset the floor to 0 and
      // weaken anti-rollback until the device next reports. lastSeen is
      // device-observation state too, so keep it (matches Go/Py).
      const prev = dev.active;
      active.firmware_version = prev && prev.payload ? prev.payload.firmware_version : "";
      active.min_secure_version = prev && prev.payload ? prev.payload.min_secure_version : 0;
      // wifiKnown is device-observation state like lastSeen, so a
      // re-provision keeps it: the device still remembers the same networks
      // and has no reason to re-report them just because the broker record
      // was replaced.
      dev.active = { payload: active, lastSeen: prev ? prev.lastSeen : null,
                     lastIP: prev ? (prev.lastIP || "") : "",
                     lastLocalAddr: prev ? (prev.lastLocalAddr || "") : "",
                     wifiKnown: prev ? (prev.wifiKnown ?? null) : null };
      dev.pending = null;
      dev.brokerURLDropped = "";
      this._saveLocked(dev);
      return dev;
    });
  }

  // dropPendingBrokerURL removes an operator-staged broker_url from the pending
  // (one that differs from the active record's) and remembers it in
  // brokerURLDropped. The /sync handler calls it when the device asking turns
  // out not to be legacy firmware: the address would never be sent, and
  // leaving it queued would promote it into the active record as if the device
  // had taken it.
  //
  // The pending survives with its version bumped, even when the address was
  // all it held. The bump is what retires a candidate the device may already
  // have stored from the version that carried the address — the firmware's
  // probe compares only the version number, so reusing it (now, or for the
  // next staging) would let that stale candidate be promoted, address
  // included.
  //
  // observedVersion is the config version the device reports. When it equals
  // the pending's, the device already applied this pending — address
  // included, back when it was still legacy — and upgraded before
  // acknowledging it; nothing is dropped, so the acknowledgement promotes it
  // as usual (dropping would also strand a PSK rotation the device has
  // already taken). Returns the dropped URL, "" when there was none. Mirror of
  // Go DropPendingBrokerURL.
  dropPendingBrokerURL(id, observedVersion) {
    if (!validDeviceID(id)) throw new RegistryError(`registry: invalid device_id ${JSON.stringify(id)}`);
    return this._withLock(id, () => {
      const dev = this._loadLocked(id);
      const act = dev.active.payload;
      if (!dev.pending || !dev.pending.payload.broker_url) return "";
      if (dev.pending.payload.broker_url === act.broker_url) return "";
      if (dev.pending.payload.version === observedVersion) return "";
      const dropped = dev.pending.payload.broker_url;
      dev.brokerURLDropped = dropped;
      dev.pending.payload.broker_url = act.broker_url;
      dev.pending.payload.version += 1;
      this._saveLocked(dev);
      return dropped;
    });
  }

  setPending(id, update) {
    if (!validDeviceID(id)) throw new RegistryError(`registry: invalid device_id ${JSON.stringify(id)}`);
    if (update.psk_hex) {
      if (update.psk_hex.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(update.psk_hex)) {
        throw new RegistryError("registry: psk_hex must be 64 lowercase hex chars");
      }
      update.psk_hex = update.psk_hex.toLowerCase();
    }
    return this._withLock(id, () => {
      const dev = this._loadLocked(id);
      const base = dev.pending ? dev.pending.payload : dev.active.payload;
      const merged = mergePayload(base, update);
      if (update.broker_url) dev.brokerURLDropped = ""; // a new re-point supersedes the old report
      let next = dev.active.payload.version + 1;
      if (dev.pending && dev.pending.payload.version >= next) next = dev.pending.payload.version + 1;
      merged.version = next;
      // A queued pending is never withdrawn: undoing it leaves a pending that
      // equals active, under a new version, delivered and promoted like any
      // other. Withdrawing it would let the next staging reuse the same number
      // (active.version+1) for different content — and the firmware's
      // candidate probe compares only the number, as does the AES-GCM AAD.
      // Versions only move forward (Go SetPending).
      // Asking for the recorded network is a real change when the device says
      // it last used another (its list is most-recent first).
      const known = dev.active.wifiKnown ?? [];
      const movedOff = !!update.wifi_ssid && known.length > 0 && known[0].ssid !== update.wifi_ssid;
      if (!dev.pending && !movedOff && payloadEquivalent(merged, dev.active.payload)) {
        // nothing queued, nothing to change: no version was handed out
      } else {
        // The active record's WiFi network is not carried into a new pending:
        // the device was already sent there, and may have been moved since from
        // its own screen. One still waiting in an unapplied pending is kept.
        // After the comparison above, never before: without its SSID an
        // unchanged payload would stage a version that changes nothing.
        if (!dev.pending && !update.wifi_ssid) {
          merged.wifi_ssid = "";
          merged.wifi_pass = "";
        }
        dev.pending = { payload: merged, createdAt: new Date() };
      }
      this._saveLocked(dev);
      return dev;
    });
  }

  // reportSettings applies device-reported display settings (theme / brightness
  // / volume / autorotate) to the stored config WITHOUT bumping the version.
  // The device owns these fields (the user sets them on-screen), so the broker
  // mirrors them into Active — and into a queued Pending, if any, so an in-flight
  // OTA/config change does not re-introduce the stale value on promotion.
  // See compat/SETTINGS_REPORT.md.
  reportSettings(id, s) {
    if (!validDeviceID(id)) throw new RegistryError(`registry: invalid device_id ${JSON.stringify(id)}`);
    return this._withLock(id, () => {
      const dev = this._loadLocked(id);
      let changed = applyReported(dev.active.payload, s);
      // Observed state, replaced wholesale rather than merged: the device is
      // the only authority on what it remembers, and a network it has
      // forgotten must disappear here too, or set_wifi would keep offering a
      // password-free switch to something no longer stored. A null/absent
      // report (firmware too old to send the list) leaves the last known one
      // alone instead of erasing it.
      if (s.wifi_known != null &&
          JSON.stringify(dev.active.wifiKnown ?? null) !== JSON.stringify(s.wifi_known)) {
        dev.active.wifiKnown = s.wifi_known;
        changed = true;
      }
      if (dev.pending) {
        changed = applyReported(dev.pending.payload, s) || changed;
      }
      if (changed) this._saveLocked(dev);
      return dev;
    });
  }

  maybePromote(id, observedVersion, usedPendingPSK) {
    if (!validDeviceID(id)) throw new RegistryError(`registry: invalid device_id ${JSON.stringify(id)}`);
    return this._withLock(id, () => {
      let dev;
      try { dev = this._loadLocked(id); } catch (e) { if (e instanceof NotFound) return false; throw e; }
      if (!dev.pending || observedVersion !== dev.pending.payload.version) return false;
      // Allow promotion without a pending-PSK signature only when the
      // rotation does not actually change the PSK. Otherwise theme- /
      // city- / brightness-only pending updates would never promote.
      if (!usedPendingPSK && dev.pending.payload.psk_hex !== dev.active.payload.psk_hex) return false;
      const promotedPayload = dev.pending.payload;
      // The device has applied this payload, so the WiFi password has done its
      // one job and now lives in the device's own store. Dropping it here is
      // what keeps the registry from accumulating every network credential the
      // fleet was ever handed. The SSID stays: it is not a secret, and it is
      // genuinely useful to see which network a device is meant to be on.
      promotedPayload.wifi_pass = "";
      // A pending that did not move the device says nothing about its network,
      // so the last one it was sent to stands.
      if (!promotedPayload.wifi_ssid) promotedPayload.wifi_ssid = dev.active.payload.wifi_ssid || "";
      dev.active = {
        payload: promotedPayload,
        lastSeen: new Date(),
        lastIP: dev.active.lastIP || "",
        lastLocalAddr: dev.active.lastLocalAddr || "",
        // Observed state survives a config promote untouched — the device
        // reports it on its own cadence and a promote knows nothing about it.
        // Without this the list would be wiped on every promote and set_wifi
        // would fall back to asking for a password it already has.
        wifiKnown: dev.active.wifiKnown ?? null,
      };
      dev.pending = null;
      this._saveLocked(dev);
      return true;
    });
  }

  // touch records freshness and the source address the request came from.
  //
  // lastIP exists so the broker can answer "which of MY addresses is on the
  // device's network" when staging an OTA: a host with WiFi and Ethernet on
  // different subnets would otherwise hand out a firmware_url the device
  // cannot reach, and — worse — one the firmware treats as a foreign origin,
  // so it withholds the HMAC headers and the download 401s.
  //
  // remoteAddr is "host:port" or a bare host; anything that is not a usable
  // IPv4 literal leaves the recorded address alone rather than clearing it, so
  // a request arriving over IPv6 or loopback does not erase the LAN address a
  // later OTA wants to match against.
  //
  // localAddr is OUR side of the same connection, "<ipv4>:<port>" — what the
  // device dialled, taken from the socket and never from the Host header. It is
  // the only address known to match the device's NVS svc_url, which the
  // firmware compares OTA origins against by exact strcmp: hand it a
  // firmware_url on any other address of ours and it withholds the HMAC
  // headers, so /firmware/ 401s and — unlike the manifest gate — the version
  // gets poisoned on-device after three tries. Same rule as remoteAddr: an
  // unusable value leaves the last good one in place, because a stale broker
  // origin still beats guessing among this host's interfaces.
  touch(id, remoteAddr = "", localAddr = "") {
    if (!validDeviceID(id)) return;
    const ip = remoteIPv4(remoteAddr);
    const local = localIPv4Port(localAddr);
    this._withLock(id, () => {
      let dev;
      try { dev = this._loadLocked(id); } catch (e) { if (e instanceof NotFound) return; throw e; }
      dev.active.lastSeen = new Date();
      if (ip) dev.active.lastIP = ip;
      if (local) dev.active.lastLocalAddr = local;
      this._saveLocked(dev);
    });
  }

  // setSerial persists X-Tmon-Serial / X-Tmon-Sku reported by the
  // device on /sync. Non-destructive: empty strings preserve existing
  // values. Unknown devices are silently ignored.
  setSerial(id, serial, sku) {
    if (!validDeviceID(id)) return;
    this._withLock(id, () => {
      let dev;
      try { dev = this._loadLocked(id); } catch (e) { if (e instanceof NotFound) return; throw e; }
      let changed = false;
      if (serial && serial !== dev.serialNumber) { dev.serialNumber = serial; changed = true; }
      if (sku && sku !== dev.hwSku) { dev.hwSku = sku; changed = true; }
      if (changed) this._saveLocked(dev);
    });
  }

  // setChannel persists the device's release track ("" / "stable" vs "dev").
  // Device-level (like setSerial), applied immediately — it only steers which
  // GitHub asset the OTA loop fetches; the firmware never sees it. Unknown
  // devices are silently ignored.
  setChannel(id, channel) {
    if (!validDeviceID(id)) return;
    const norm = normalizeChannel(channel);
    this._withLock(id, () => {
      let dev;
      try { dev = this._loadLocked(id); } catch (e) { if (e instanceof NotFound) return; throw e; }
      if (norm !== dev.channel) { dev.channel = norm; this._saveLocked(dev); }
    });
  }

  // setActiveFirmwareVersion records the version the device reports it is
  // actually RUNNING (X-Tmon-Fw-Version), into active.firmware_version. Unsigned
  // metadata, like setSerial. Only-on-change to keep TOML churn bounded under a
  // 60s poll. Unknown devices are silently ignored. This keeps the OTA
  // auto-discovery loop honest after a canary revert: decide() compares the
  // candidate release against active.payload.firmware_version, so persisting
  // the real running version stops it re-staging a build the device rolled back.
  setActiveFirmwareVersion(id, version) {
    if (!validDeviceID(id)) return;
    const v = String(version || "");
    if (!v) return;
    this._withLock(id, () => {
      let dev;
      try { dev = this._loadLocked(id); } catch (e) { if (e instanceof NotFound) return; throw e; }
      if (dev.active.payload.firmware_version === v) return;
      dev.active.payload.firmware_version = v;
      this._saveLocked(dev);
    });
  }

  // setBlockedFirmwareVersion records (or clears, when version is "") the
  // per-device OTA revert tombstone — a firmware version the auto-discovery
  // loop must not re-stage. Written by tokenmonitor_revert with the version the
  // device is being reverted FROM. Only-on-change; unknown devices ignored.
  // Mirror of go/py stores.
  setBlockedFirmwareVersion(id, version) {
    if (!validDeviceID(id)) return;
    const v = String(version || "");
    this._withLock(id, () => {
      let dev;
      try { dev = this._loadLocked(id); } catch (e) { if (e instanceof NotFound) return; throw e; }
      if (dev.blockedFirmwareVersion === v) return;
      dev.blockedFirmwareVersion = v;
      this._saveLocked(dev);
    });
  }

  // recordMinSV mirrors the anti-rollback floor the device reports in
  // X-Tmon-Min-Sv. It FOLLOWS the device, including downwards.
  //
  // It used to be monotonic here, on the reasoning that a spoofed-high value
  // could only lock a device out of downgrades. That stopped being true once
  // the broker began refusing to stage a manifest whose floor sits below the
  // device's (predictDeviceGate): a mirror that is stale-high now blocks
  // legitimate updates too, and the operator sees a refusal citing a floor the
  // device does not actually have.
  //
  // Following the device is safe. tmon_min_sv is the device's own state and the
  // device enforces it regardless of what it told us; the header is unsigned
  // metadata by contract (compat/SECURITY.md), so a lie here cannot make the
  // device install anything it would otherwise refuse — it can only make the
  // broker offer something the device then rejects, which is the pre-existing
  // behaviour for every unsigned header. Monotonicity is still enforced where
  // it belongs: mergePayload refuses to LOWER the floor via a pushed config.
  recordMinSV(id, sv) {
    if (!validDeviceID(id)) return;
    this._withLock(id, () => {
      let dev;
      try { dev = this._loadLocked(id); } catch (e) { if (e instanceof NotFound) return; throw e; }
      const cur = Number(dev.active.payload.min_secure_version || 0);
      if (Number(sv) === cur) return;
      dev.active.payload.min_secure_version = Number(sv);
      this._saveLocked(dev);
    });
  }

  psksFor(id) {
    const dev = this.load(id);
    const active = dev.active.payload.psk_hex ? Buffer.from(dev.active.payload.psk_hex, "hex") : null;
    let pending = null;
    if (dev.pending && dev.pending.payload.psk_hex && dev.pending.payload.psk_hex !== dev.active.payload.psk_hex) {
      pending = Buffer.from(dev.pending.payload.psk_hex, "hex");
    }
    return { active, pending };
  }

  list() {
    const out = [];
    let entries;
    try { entries = readdirSync(this.dir).sort(); }
    catch { return []; }
    for (const name of entries) {
      if (!name.endsWith(".toml")) continue;
      const id = name.slice(0, -5);
      if (!validDeviceID(id)) continue;
      try { out.push(this.load(id)); } catch { /* skip */ }
    }
    return out;
  }

  // listDeviceIds returns just the device_id slugs found on disk, sorted
  // ascending. Cheaper than list() for callers that only need IDs (e.g.
  // the mDNS advertiser populating the TXT `devs=` record).
  listDeviceIds() {
    let entries;
    try { entries = readdirSync(this.dir).sort(); }
    catch { return []; }
    const out = [];
    for (const name of entries) {
      if (!name.endsWith(".toml")) continue;
      const id = name.slice(0, -5);
      if (!validDeviceID(id)) continue;
      out.push(id);
    }
    return out;
  }
}

// Per-provider mode helpers — mirror of the Go registry. "auto" trusts the
// broker's credential detection; "subscription"/"api_key" are device-side
// display overrides; "disabled" hides the provider. The legacy bool set
// (providers) is read for migration only and lifted into provider_modes.
export function providerModeEnabled(m) { return m != null && m !== "" && m !== "disabled"; }
export function validProviderMode(s) {
  return s === "disabled" || s === "auto" || s === "subscription" || s === "api_key";
}
export function providerModeFromBool(b) { return b ? "auto" : "disabled"; }
function providersToModes(p) {
  if (p == null) return null;
  return {
    claude: providerModeFromBool(!!p.claude),
    codex: providerModeFromBool(!!p.codex),
    gemini: providerModeFromBool(!!p.gemini),
  };
}

function emptyPayload() {
  return {
    version: 0, broker_url: "", psk_hex: "", city: "",
    br_day: 0, br_night: 0, vol: null,
    providers: null, provider_modes: null, autorotate_enabled: null, autorotate_interval_s: null,
    theme_mode: "",
    // Virtual pet — device-owned display settings, synced like theme/brightness.
    // pet_enabled null = no change (default true on-device); pet_species null =
    // not picked yet (no sentinel stored); pet_name "" = use species default.
    pet_enabled: null, pet_species: null, pet_name: "",
    // WiFi. wifi_ssid alone means "switch to a network the device already
    // remembers" — it holds the password, so asking the operator to retype it
    // is the friction tokenmonitor_set_wifi exists to remove. A password is
    // only needed for a network the device has never seen.
    //
    // wifi_pass is deliberately NOT carried into active on promote. Unlike
    // psk_hex, which the broker must keep to sign every later request, a WiFi
    // password has exactly one job — get onto the network once — after which
    // the device holds it in its own remembered-networks store. Keeping it
    // would mean the registry accumulated every network credential the fleet
    // was ever given, on disk, to no purpose.
    wifi_ssid: "", wifi_pass: "",
    // Custom panel — device-owned display setting, same shape as pet_enabled.
    // null = no change (default false on-device, opt-in).
    panel_enabled: null,
    // null = "no opinion" (use global default); [] = clear override.
    gemini_models: null,
    // Diagnostic log upload toggle (NVS tmon_log_en). null = no change;
    // dev units default on, factory units default off on-device.
    log_enabled: null,
    // All-or-nothing OTA fields. Empty strings travel alongside any
    // config change without arming an update; the firmware ignores
    // the trio unless all three are non-empty + well-formed.
    firmware_url: "", firmware_sha256: "", firmware_version: "",
    // Schema v2: signed manifest envelope (paired) + anti-rollback
    // floor (monotonic, packed 8.8.16 = major.minor.patch).
    firmware_manifest_b64: "", firmware_manifest_sig_b64: "",
    min_secure_version: 0,
  };
}

function payloadToTomlObj(p) {
  const d = { version: Number(p.version) };
  if (p.broker_url) d.broker_url = p.broker_url;
  if (p.psk_hex) d.psk_hex = p.psk_hex;
  if (p.city) d.city = p.city;
  if (p.br_day) d.br_day = Number(p.br_day);
  if (p.br_night) d.br_night = Number(p.br_night);
  // vol == null means "never set" (omit); vol === 0 is an explicit mute and
  // must survive the round-trip, so guard on != null rather than truthiness.
  if (p.vol != null) d.vol = Number(p.vol);
  // provider_modes is the canonical field; the legacy providers bool table
  // is never written (loadLocked migrates it on read).
  if (p.provider_modes != null) {
    d.provider_modes = {
      claude: String(p.provider_modes.claude || ""),
      codex: String(p.provider_modes.codex || ""),
      gemini: String(p.provider_modes.gemini || ""),
    };
  }
  if (p.autorotate_enabled != null) d.autorotate_enabled = !!p.autorotate_enabled;
  if (p.autorotate_interval_s != null) d.autorotate_interval_s = Number(p.autorotate_interval_s);
  if (p.theme_mode) d.theme_mode = String(p.theme_mode);
  if (p.pet_enabled != null) d.pet_enabled = !!p.pet_enabled;
  if (p.pet_species != null) d.pet_species = Number(p.pet_species);
  if (p.pet_name) d.pet_name = String(p.pet_name);
  if (p.wifi_ssid) d.wifi_ssid = String(p.wifi_ssid);
  if (p.wifi_pass) d.wifi_pass = String(p.wifi_pass);
  if (p.panel_enabled != null) d.panel_enabled = !!p.panel_enabled;
  if (Array.isArray(p.gemini_models) && p.gemini_models.length > 0) {
    d.gemini_models = p.gemini_models.map(String);
  }
  if (p.log_enabled != null) d.log_enabled = !!p.log_enabled;
  if (p.firmware_url) d.firmware_url = String(p.firmware_url);
  if (p.firmware_sha256) d.firmware_sha256 = String(p.firmware_sha256);
  if (p.firmware_version) d.firmware_version = String(p.firmware_version);
  if (p.firmware_manifest_b64) d.firmware_manifest_b64 = String(p.firmware_manifest_b64);
  if (p.firmware_manifest_sig_b64) d.firmware_manifest_sig_b64 = String(p.firmware_manifest_sig_b64);
  if (p.min_secure_version) d.min_secure_version = Number(p.min_secure_version);
  return d;
}

function tomlObjToPayload(d) {
  d = d || {};
  return {
    version: Number(d.version || 0),
    broker_url: String(d.broker_url || ""),
    psk_hex: String(d.psk_hex || ""),
    city: String(d.city || ""),
    br_day: Number(d.br_day || 0),
    br_night: Number(d.br_night || 0),
    // vol absent on disk == "never set" (null), not 0 (which is explicit mute).
    vol: typeof d.vol === "number" ? d.vol : null,
    // Canonical field is provider_modes; fold any legacy providers bool
    // table into it and drop the bool so it is never re-emitted.
    providers: null,
    provider_modes: d.provider_modes
      ? { claude: String(d.provider_modes.claude || ""), codex: String(d.provider_modes.codex || ""), gemini: String(d.provider_modes.gemini || "") }
      : providersToModes(d.providers),
    autorotate_enabled: typeof d.autorotate_enabled === "boolean" ? d.autorotate_enabled : null,
    autorotate_interval_s: typeof d.autorotate_interval_s === "number" ? d.autorotate_interval_s : null,
    theme_mode: String(d.theme_mode || ""),
    pet_enabled: typeof d.pet_enabled === "boolean" ? d.pet_enabled : null,
    pet_species: typeof d.pet_species === "number" ? d.pet_species : null,
    pet_name: String(d.pet_name || ""),
    wifi_ssid: String(d.wifi_ssid || ""),
    wifi_pass: String(d.wifi_pass || ""),
    panel_enabled: typeof d.panel_enabled === "boolean" ? d.panel_enabled : null,
    gemini_models: Array.isArray(d.gemini_models) ? d.gemini_models.map(String) : null,
    log_enabled: typeof d.log_enabled === "boolean" ? d.log_enabled : null,
    firmware_url: String(d.firmware_url || ""),
    firmware_sha256: String(d.firmware_sha256 || ""),
    firmware_version: String(d.firmware_version || ""),
    firmware_manifest_b64: String(d.firmware_manifest_b64 || ""),
    firmware_manifest_sig_b64: String(d.firmware_manifest_sig_b64 || ""),
    min_secure_version: Number(d.min_secure_version || 0),
  };
}

// Release channel normalisation. "" means AUTO — the track is derived from
// the serial (dev unit → dev, production → stable). "stable" / "dev" are
// EXPLICIT pins that override the serial. Trim + lowercase, kept verbatim so
// a "stable" pin stays distinct from auto. Centralised so the registry, the
// OTA loop and the tools agree on the canonical form.
export function normalizeChannel(c) {
  return String(c || "").trim().toLowerCase();
}

// serialIsDev reports whether a factory serial denotes a DEVELOPMENT unit.
// Mirror of the firmware's tmon_serial_is_dev(): true iff the FAC field is
// "DEV". The canonical 24-char serial is "CWM-<SKU2>-<FAC3>-<YYWW4>-<SEQ6>-<C1>"
// (FAC is the 3rd dash-separated field); a blank-eFuse dev unit falls back to
// "DEV-<device_id>". Both the SIM serial and the tmon_dev_sn override bake
// FAC="DEV", so all dev paths land here. Case-insensitive; empty/unparseable
// → false (treated as a production/stable unit). Wire-identical across runtimes.
export function serialIsDev(serial) {
  const s = String(serial || "").trim().toUpperCase();
  if (!s) return false;
  if (s.startsWith("DEV-")) return true;
  const parts = s.split("-");
  return parts.length >= 3 && parts[2] === "DEV";
}

// effectiveChannel returns the device's PRIMARY release track for display
// (list_devices, /info): an explicit channel override wins; otherwise it's
// derived from the serial (dev unit → "dev", production → "stable"). For OTA
// routing use candidateChannels — a dev unit consumes BOTH tracks.
export function effectiveChannel(dev) {
  if (dev && dev.channel) return dev.channel;
  return (dev && serialIsDev(dev.serialNumber)) ? "dev" : "stable";
}

// candidateChannels returns the release tracks the OTA loop must consider for
// a device, newest-wins across them. A dev unit (or a dev override) tracks the
// UNION of stable + dev so it never misses a stable build that is newer than
// the current dev tip (by SemVer, a final X.Y.Z is newer than X.Y.Z-dev.<ts>).
// A production unit, or an explicit stable override, tracks stable only.
export function candidateChannels(dev) {
  const override = dev && dev.channel ? dev.channel : "";
  if (override === "stable") return ["stable"];
  if (override === "dev" || (dev && serialIsDev(dev.serialNumber))) {
    return ["stable", "dev"];
  }
  return ["stable"];
}

function deviceToTOML(dev) {
  const doc = { schema_version: SCHEMA_VERSION, device_id: dev.deviceID };
  if (dev.serialNumber) doc.serial_number = dev.serialNumber;
  if (dev.hwSku) doc.hw_sku = dev.hwSku;
  if (dev.channel) doc.channel = dev.channel;
  if (dev.blockedFirmwareVersion) doc.blocked_firmware_version = dev.blockedFirmwareVersion;
  if (dev.brokerURLDropped) doc.broker_url_dropped = dev.brokerURLDropped;
  const a = payloadToTomlObj(dev.active.payload);
  if (dev.active.lastSeen) a.last_seen = dev.active.lastSeen;
  if (dev.active.lastIP) a.last_ip = dev.active.lastIP;
  if (dev.active.lastLocalAddr) a.last_local_addr = dev.active.lastLocalAddr;
  // != null, not truthiness on length: an empty list means the device reported
  // remembering NO networks, a different answer from never having reported at
  // all — and every load() re-reads this file, so collapsing them here would
  // make the empty case unreachable.
  if (dev.active.wifiKnown != null) {
    a.wifi_known = dev.active.wifiKnown.map((n) => ({
      ssid: String(n.ssid || ""),
      verified: Boolean(n.verified),
      open: Boolean(n.open),
    }));
  }
  doc.active = a;
  if (dev.pending) {
    const p = payloadToTomlObj(dev.pending.payload);
    p.created_at = dev.pending.createdAt;
    doc.pending = p;
  }
  return stringifyTOML(doc);
}

// TOML.stringify escapes only the first control character of a string (its
// regex lacks the g flag), and none at all in one it renders as a '…' literal:
// a second one goes out raw and the file no longer parses. Strings that hold a
// control character are therefore stringified as a token and written here.
function stringifyTOML(doc) {
  const tag = `ctl-${randomBytes(8).toString("hex")}-`;
  const held = [];
  const hold = (v) => {
    // eslint-disable-next-line no-control-regex
    if (typeof v === "string" && /[\u0000-\u001f\u007f]/.test(v)) return `${tag}${held.push(v) - 1}-`;
    if (Array.isArray(v)) return v.map(hold);
    if (v && typeof v === "object" && typeof v.toISOString !== "function") {
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, hold(x)]));
    }
    return v;
  };
  const text = TOML.stringify(hold(doc));
  return text.replace(new RegExp(`"${tag}(\\d+)-"`, "g"), (_, i) => basicString(held[Number(i)]));
}

function basicString(s) {
  // eslint-disable-next-line no-control-regex
  return `"${s.replace(/["\\\u0000-\u001f\u007f]/g, (c) =>
    c === '"' || c === "\\" ? `\\${c}` : `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`)}"`;
}

function deviceFromTOML(text) {
  const d = TOML.parse(text);
  const active = {
    payload: tomlObjToPayload(d.active),
    lastSeen: d.active?.last_seen ? new Date(d.active.last_seen) : null,
    lastIP: String(d.active?.last_ip || ""),
    lastLocalAddr: String(d.active?.last_local_addr || ""),
    // Device-OBSERVED state, not configuration: the networks the device
    // remembers, by NAME only. null means the device never reported (firmware
    // predating the field) — distinct from [] meaning "I remember none".
    wifiKnown: d.active?.wifi_known != null
      ? d.active.wifi_known.map((n) => ({
          ssid: String(n.ssid || ""),
          verified: Boolean(n.verified),
          open: Boolean(n.open),
        }))
      : null,
  };
  let pending = null;
  if (d.pending) {
    pending = { payload: tomlObjToPayload(d.pending), createdAt: d.pending.created_at ? new Date(d.pending.created_at) : new Date() };
  }
  return {
    schemaVersion: Number(d.schema_version || 0),
    deviceID: String(d.device_id || ""),
    serialNumber: String(d.serial_number || ""),
    hwSku: String(d.hw_sku || ""),
    channel: normalizeChannel(d.channel),
    blockedFirmwareVersion: String(d.blocked_firmware_version || ""),
    // An operator-staged broker_url that was removed from the pending without
    // ever being sent, because the device turned out to run firmware that
    // resolves the broker by mDNS. Kept so list_devices can say what happened
    // to the re-point; cleared by the next staged broker_url or a
    // re-provision. Device-level, never on the wire. Mirror of Go
    // BrokerURLDropped.
    brokerURLDropped: String(d.broker_url_dropped || ""),
    active,
    pending,
  };
}

// applyReported overlays device-owned fields onto a payload, clamping numeric
// ranges and ignoring an unknown theme_mode. Returns true if anything changed.
// Operator-owned fields (city, providers, firmware, psk, ...) are never touched.
function applyReported(p, s) {
  let changed = false;
  const clamp = (v, lo, hi) => (v < lo ? lo : v > hi ? hi : v);
  if (s.theme_mode === "day" || s.theme_mode === "night" || s.theme_mode === "auto") {
    if (p.theme_mode !== s.theme_mode) { p.theme_mode = s.theme_mode; changed = true; }
  }
  if (s.br_day != null) {
    const v = clamp(Math.trunc(Number(s.br_day)), 10, 100);
    if (p.br_day !== v) { p.br_day = v; changed = true; }
  }
  if (s.br_night != null) {
    const v = clamp(Math.trunc(Number(s.br_night)), 5, 100);
    if (p.br_night !== v) { p.br_night = v; changed = true; }
  }
  if (s.vol != null) {
    const v = clamp(Math.trunc(Number(s.vol)), 0, 100);
    if (p.vol !== v) { p.vol = v; changed = true; }
  }
  if (s.autorotate_enabled != null) {
    const b = Boolean(s.autorotate_enabled);
    if (p.autorotate_enabled !== b) { p.autorotate_enabled = b; changed = true; }
  }
  if (s.autorotate_interval_s != null) {
    const v = clamp(Math.trunc(Number(s.autorotate_interval_s)), 1, 300);
    if (p.autorotate_interval_s !== v) { p.autorotate_interval_s = v; changed = true; }
  }
  if (s.pet_enabled != null) {
    const b = Boolean(s.pet_enabled);
    if (p.pet_enabled !== b) { p.pet_enabled = b; changed = true; }
  }
  if (s.panel_enabled != null) {
    const b = Boolean(s.panel_enabled);
    if (p.panel_enabled !== b) { p.panel_enabled = b; changed = true; }
  }
  if (s.pet_species != null) {
    // Clamp to the species enum 0..9 like every other numeric field. Absence
    // (null) is handled by the caller — the device omits the field until it
    // has picked a species, so no sentinel is stored.
    const v = clamp(Math.trunc(Number(s.pet_species)), 0, 9);
    if (p.pet_species !== v) { p.pet_species = v; changed = true; }
  }
  if (s.pet_name != null) {
    const name = clipCodePoints(s.pet_name, 15);
    if (p.pet_name !== name) { p.pet_name = name; changed = true; }
  }
  return changed;
}

function mergePayload(base, upd) {
  return {
    version: base.version,
    broker_url: upd.broker_url || base.broker_url,
    psk_hex: upd.psk_hex || base.psk_hex,
    city: upd.city || base.city,
    br_day: (upd.br_day !== undefined && upd.br_day !== null && upd.br_day !== 0) ? upd.br_day : base.br_day,
    br_night: (upd.br_night !== undefined && upd.br_night !== null && upd.br_night !== 0) ? upd.br_night : base.br_night,
    vol: (upd.vol !== undefined && upd.vol !== null) ? upd.vol : base.vol,
    providers: null,
    provider_modes: upd.provider_modes != null
      ? upd.provider_modes
      : (upd.providers != null ? providersToModes(upd.providers) : (base.provider_modes ?? null)),
    autorotate_enabled: upd.autorotate_enabled != null ? upd.autorotate_enabled : base.autorotate_enabled,
    autorotate_interval_s: upd.autorotate_interval_s != null ? upd.autorotate_interval_s : base.autorotate_interval_s,
    theme_mode: upd.theme_mode || base.theme_mode,
    pet_enabled: upd.pet_enabled != null ? upd.pet_enabled : base.pet_enabled,
    pet_species: upd.pet_species != null ? upd.pet_species : base.pet_species,
    pet_name: upd.pet_name || base.pet_name,
    // WiFi moves as a PAIR, always. A password belongs to one SSID, so a new
    // SSID takes the update's password even when that is empty ("switch to a
    // network you already remember") — carrying the previous SSID's password
    // forward would ship the wrong credential for the new network. Keyed on
    // the SSID: a bare password has nothing to apply to.
    wifi_ssid: upd.wifi_ssid || base.wifi_ssid,
    wifi_pass: upd.wifi_ssid ? upd.wifi_pass : base.wifi_pass,
    panel_enabled: upd.panel_enabled != null ? upd.panel_enabled : base.panel_enabled,
    gemini_models: Array.isArray(upd.gemini_models)
      ? upd.gemini_models.slice()
      : base.gemini_models,
    log_enabled: upd.log_enabled != null ? upd.log_enabled : base.log_enabled,
    firmware_url: upd.firmware_url || base.firmware_url,
    firmware_sha256: upd.firmware_sha256 || base.firmware_sha256,
    firmware_version: upd.firmware_version || base.firmware_version,
    firmware_manifest_b64: upd.firmware_manifest_b64 || base.firmware_manifest_b64,
    firmware_manifest_sig_b64: upd.firmware_manifest_sig_b64 || base.firmware_manifest_sig_b64,
    // Monotonic: never lowers.
    min_secure_version: Math.max(Number(upd.min_secure_version || 0), Number(base.min_secure_version || 0)),
  };
}

function payloadEquivalent(a, b) {
  if (a.broker_url !== b.broker_url || a.psk_hex !== b.psk_hex || a.city !== b.city) return false;
  if (a.br_day !== b.br_day || a.br_night !== b.br_night || a.vol !== b.vol) return false;
  if ((a.provider_modes == null) !== (b.provider_modes == null)) return false;
  if (a.provider_modes != null && (a.provider_modes.claude !== b.provider_modes.claude || a.provider_modes.codex !== b.provider_modes.codex || a.provider_modes.gemini !== b.provider_modes.gemini)) return false;
  if ((a.autorotate_enabled == null) !== (b.autorotate_enabled == null)) return false;
  if (a.autorotate_enabled != null && a.autorotate_enabled !== b.autorotate_enabled) return false;
  if ((a.autorotate_interval_s == null) !== (b.autorotate_interval_s == null)) return false;
  if (a.autorotate_interval_s != null && a.autorotate_interval_s !== b.autorotate_interval_s) return false;
  if ((a.theme_mode || "") !== (b.theme_mode || "")) return false;
  if ((a.pet_enabled == null) !== (b.pet_enabled == null)) return false;
  if (a.pet_enabled != null && a.pet_enabled !== b.pet_enabled) return false;
  if ((a.panel_enabled == null) !== (b.panel_enabled == null)) return false;
  if (a.panel_enabled != null && a.panel_enabled !== b.panel_enabled) return false;
  if ((a.pet_species == null) !== (b.pet_species == null)) return false;
  if (a.pet_species != null && a.pet_species !== b.pet_species) return false;
  if ((a.pet_name || "") !== (b.pet_name || "")) return false;
  // wifi_pass is compared even though a promoted active always has it empty.
  // That asymmetry is the point: re-staging the SSID the device is already on,
  // WITH a password, is how an operator fixes a network whose password
  // changed. Comparing the SSID alone would call that a no-op and silently
  // drop the fix.
  if ((a.wifi_ssid || "") !== (b.wifi_ssid || "")) return false;
  if ((a.wifi_pass || "") !== (b.wifi_pass || "")) return false;
  const am = Array.isArray(a.gemini_models) ? a.gemini_models : [];
  const bm = Array.isArray(b.gemini_models) ? b.gemini_models : [];
  if (am.length !== bm.length) return false;
  for (let i = 0; i < am.length; i++) {
    if (am[i] !== bm[i]) return false;
  }
  if ((a.log_enabled == null) !== (b.log_enabled == null)) return false;
  if (a.log_enabled != null && a.log_enabled !== b.log_enabled) return false;
  if ((a.firmware_url || "") !== (b.firmware_url || "")) return false;
  if ((a.firmware_sha256 || "") !== (b.firmware_sha256 || "")) return false;
  if ((a.firmware_version || "") !== (b.firmware_version || "")) return false;
  if ((a.firmware_manifest_b64 || "") !== (b.firmware_manifest_b64 || "")) return false;
  if ((a.firmware_manifest_sig_b64 || "") !== (b.firmware_manifest_sig_b64 || "")) return false;
  if ((a.min_secure_version || 0) !== (b.min_secure_version || 0)) return false;
  return true;
}

export const _testing = { emptyPayload, deviceFromTOML, deviceToTOML };
