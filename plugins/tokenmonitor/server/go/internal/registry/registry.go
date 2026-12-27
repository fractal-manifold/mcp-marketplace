// Package registry persists per-device configuration for the tokenmonitor-mcp
// control plane. Each device gets one TOML file under devicesDir; reads
// and writes are serialised with flock so leader/follower processes
// can't race each other. The store is the source of truth for which
// PSK and broker URL a given device is supposed to be running, and
// holds an optional `pending` config used to roll changes out safely:
//
//   - active = what the device is believed to be running right now
//   - pending = what we want it to switch to next
//
// Promotion (pending → active) only happens once the device has proved
// it is actually running the pending version: it must sign a request
// with the pending PSK and report config_version == pending.version. A
// stale or failed pending never overwrites the known-good active, and
// the firmware does its own candidate/rollback dance on top of this so
// a bad URL can't brick anything.
package registry

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/fractal-manifold/tokenmonitor-mcp/internal/filelock"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/textutil"
)

// SchemaVersion identifies the on-disk TOML layout. Bump when fields move
// or get renamed so callers can refuse incompatible files instead of
// silently producing junk.
//
// v2 adds: device.serial_number, device.hw_sku (factory identity),
//
//	pending.firmware_manifest_b64 / firmware_manifest_sig_b64
//	(signed OTA manifest delivered alongside the .bin URL),
//	active.min_secure_version (anti-rollback floor mirrored
//	from the device's tmon_min_sv NVS key).
//
// v1 files load with empty serial / hw_sku / manifest fields and are
// re-serialised as v2 on the next save (migration in loadLocked).
// v3 adds: device.channel (release track: "" / "stable" vs "dev"). It's
// a device-level attribute (like serial_number / hw_sku), NOT a config
// payload field — the firmware never receives it; the broker uses it only
// to pick which GitHub asset to fetch (latest vs the rolling dev tag).
// v0/v1/v2 files load with channel="" (== stable) and are re-serialised
// as v3 on the next save.
const SchemaVersion = 3

// ProviderSet is the LEGACY per-provider enable bool (NVS keys prov_*).
// It survives only so old on-disk device TOMLs ([active.providers] with
// bool values) and the bool provision/MCP args still decode; loadLocked
// migrates it into ProviderModes and never writes it again. New code must
// use ProviderModes.
type ProviderSet struct {
	Claude bool `toml:"claude"`
	Codex  bool `toml:"codex"`
	Gemini bool `toml:"gemini"`
}

// ProviderMode is the per-provider mode that replaced the enable bool. The
// firmware persists the same four values as an NVS u8 (0..3); the broker
// keeps them as strings so the wire and TOML stay human-readable. "auto"
// trusts the broker's credential detection; "subscription" / "api_key" are
// device-side display overrides; "disabled" hides the provider.
type ProviderMode string

const (
	ProviderModeDisabled     ProviderMode = "disabled"
	ProviderModeAuto         ProviderMode = "auto"
	ProviderModeSubscription ProviderMode = "subscription"
	ProviderModeAPIKey       ProviderMode = "api_key"
)

// Enabled reports whether a provider in this mode is polled / shown. An
// empty string is treated as disabled (it only arises from a half-built
// set, which we never emit).
func (m ProviderMode) Enabled() bool {
	return m != "" && m != ProviderModeDisabled
}

// ValidProviderMode reports whether s is one of the four canonical modes.
func ValidProviderMode(s string) bool {
	switch ProviderMode(s) {
	case ProviderModeDisabled, ProviderModeAuto, ProviderModeSubscription, ProviderModeAPIKey:
		return true
	}
	return false
}

// ProviderModeFromBool maps a legacy enable bool onto a mode: true → auto,
// false → disabled. Used when migrating old records and when an operator
// uses the coarse bool provision/MCP args.
func ProviderModeFromBool(b bool) ProviderMode {
	if b {
		return ProviderModeAuto
	}
	return ProviderModeDisabled
}

// ProviderModeSet is the per-provider mode triple stored under the TOML
// table [<section>.provider_modes] and emitted on the /sync wire as the
// "provider_modes" object (alongside a derived legacy "providers" bool map).
type ProviderModeSet struct {
	Claude ProviderMode `toml:"claude"`
	Codex  ProviderMode `toml:"codex"`
	Gemini ProviderMode `toml:"gemini"`
}

// providerSetToModes lifts a legacy bool set into a mode set (nil-safe).
func providerSetToModes(p *ProviderSet) *ProviderModeSet {
	if p == nil {
		return nil
	}
	return &ProviderModeSet{
		Claude: ProviderModeFromBool(p.Claude),
		Codex:  ProviderModeFromBool(p.Codex),
		Gemini: ProviderModeFromBool(p.Gemini),
	}
}

// migrateProviderModes makes ProviderModes the single source of truth: a
// legacy Providers bool set (from an old TOML file or a bool arg path) is
// lifted into ProviderModes when the latter is absent, then dropped so it
// is never re-serialised.
func migrateProviderModes(p *ConfigPayload) {
	if p.ProviderModes == nil && p.Providers != nil {
		p.ProviderModes = providerSetToModes(p.Providers)
	}
	p.Providers = nil
}

// ConfigPayload is the set of values a config_sync delivery can carry.
// All non-Version fields are optional in pending payloads; an empty
// value means "don't touch on the device". Active payloads, by
// contrast, are the snapshot of the last fully-applied config and
// therefore have every field populated.
type ConfigPayload struct {
	Version   uint32 `toml:"version"`
	BrokerURL string `toml:"broker_url,omitempty"`
	PSKHex    string `toml:"psk_hex,omitempty"`
	City      string `toml:"city,omitempty"`
	BrDay     *uint8 `toml:"br_day,omitempty"`
	BrNight   *uint8 `toml:"br_night,omitempty"`
	Vol       *uint8 `toml:"vol,omitempty"`
	// Providers is the legacy bool set — read for migration only, never
	// written (loadLocked folds it into ProviderModes). ProviderModes is
	// the live per-provider mode triple.
	Providers           *ProviderSet     `toml:"providers,omitempty"`
	ProviderModes       *ProviderModeSet `toml:"provider_modes,omitempty"`
	AutorotateEnabled   *bool            `toml:"autorotate_enabled,omitempty"`
	AutorotateIntervalS *uint16          `toml:"autorotate_interval_s,omitempty"`
	// ThemeMode is the on-device palette mode: "day", "night", or "auto"
	// (the latter follows sunrise/sunset). Empty string means "no
	// opinion" / "don't touch on the device" for partial pending updates;
	// see compat/tool-schemas.json for the enum.
	ThemeMode string `toml:"theme_mode,omitempty"`
	// PetEnabled toggles the on-device virtual pet. Pointer so an omitted
	// field means "no change". PetSpecies is the species enum 0..9
	// (0=cat,1=dog,2=dragon,3=robot,4=blob,5=slime,6=duck,7=penguin,
	// 8=owl,9=ghost); pointer so absence (device hasn't picked yet) leaves
	// it untouched — no sentinel is stored. PetName is the user-given pet
	// name, up to 15 chars; empty string means "use the species default
	// name" (device-side). These are device-owned display settings, synced
	// exactly like theme_mode / brightness; see compat/SETTINGS_REPORT.md.
	PetEnabled *bool `toml:"pet_enabled,omitempty"`
	// PanelEnabled toggles the on-device custom-panel screen (broker-fed
	// charts/tables). Pointer so an omitted field means "no change"; default
	// is false (opt-in). Device-owned display setting, synced exactly like
	// pet_enabled / theme_mode / brightness.
	PanelEnabled *bool  `toml:"panel_enabled,omitempty"`
	PetSpecies   *uint8 `toml:"pet_species,omitempty"`
	PetName      string `toml:"pet_name,omitempty"`
	// WiFiSSID / WiFiPass move the device onto a different network. Sending
	// the SSID alone means "switch to a network you already remember" — the
	// device holds the password and asking the operator to retype it is the
	// friction this exists to remove. A password is only needed for a network
	// the device has never seen; tokenmonitor_set_wifi checks the device's
	// reported WiFiKnown list and asks for one only then.
	//
	// WiFiPass is deliberately NOT carried into Active when a pending is
	// promoted (see StripConsumedSecrets). Unlike PSKHex, which the broker
	// must keep to sign every subsequent request, a WiFi password has exactly
	// one job — get onto the network once — after which the device holds it
	// in its own remembered-networks store. Keeping it would mean the
	// registry accumulated every network credential the fleet was ever given,
	// on disk, to no purpose.
	WiFiSSID string `toml:"wifi_ssid,omitempty"`
	WiFiPass string `toml:"wifi_pass,omitempty"`
	// GeminiModels overrides service.toml [gemini].models for this
	// device. The broker honours this list when serving /usage/gemini
	// for the device. Empty means "use the global default". Max 3 entries;
	// excess is silently clamped on the broker side.
	GeminiModels []string `toml:"gemini_models,omitempty"`
	// LogEnabled toggles the device's diagnostic log upload (NVS key
	// tmon_log_en). Pointer so an omitted field means "no change": dev
	// units default ON on-device and factory units default OFF, so this is
	// how an operator opts a production unit into log streaming (or
	// silences a dev unit) without a reflash.
	LogEnabled *bool `toml:"log_enabled,omitempty"`
	// FirmwareURL / FirmwareSHA256 / FirmwareVersion carry a staged OTA
	// update through the same pending envelope as a config change. All
	// three must be present in the pending payload for the firmware's
	// config_sync to arm the on-device tmon_ota_* NVS keys (see
	// firmware/components/ota/src/tmon_ota.c). The URL must be HTTPS so
	// the device's CA bundle applies; the SHA-256 is the integrity
	// anchor since the .bin itself is not signed; the version string
	// must match the esp_app_desc baked into the binary so the device
	// can refuse to re-install or downgrade.
	FirmwareURL     string `toml:"firmware_url,omitempty"`
	FirmwareSHA256  string `toml:"firmware_sha256,omitempty"`
	FirmwareVersion string `toml:"firmware_version,omitempty"`
	// FirmwareManifestB64 is the base64 of the canonical-JSON Ed25519
	// manifest produced by `firmware/components/ota/scripts/manifest.py
	// sign`. FirmwareManifestSigB64 is the base64 of the 64-byte raw
	// signature over those exact bytes. Both fields travel inside the
	// AES-CTR-encrypted pending blob; the firmware verifies the
	// signature with one of the pubkeys in tmon_ota_pubkey_{current,next}
	// BEFORE downloading the .bin. See firmware/components/ota/include/
	// tmon_manifest.h for the canonical key order.
	FirmwareManifestB64    string `toml:"firmware_manifest_b64,omitempty"`
	FirmwareManifestSigB64 string `toml:"firmware_manifest_sig_b64,omitempty"`
	// MinSecureVersion mirrors the device's tmon_min_sv NVS key (packed
	// 8.8.16 = major.minor.patch). Pending payloads must satisfy
	// manifest.min_secure_version >= active.MinSecureVersion or the
	// firmware refuses to apply. Tracked here so revert-via-MCP can
	// surface "this rollback would violate anti-rollback" before it
	// touches the device.
	MinSecureVersion uint32 `toml:"min_secure_version,omitempty"`
}

type Active struct {
	ConfigPayload
	LastSeen time.Time `toml:"last_seen,omitempty"`
	// LastIP is the source address the device was last seen from, observed
	// state exactly like LastSeen. It exists so the broker can answer "which
	// of MY addresses is on the device's network" when staging an OTA: a host
	// with WiFi and Ethernet on different subnets would otherwise hand out a
	// firmware_url the device cannot reach, and — worse — one the firmware
	// treats as a foreign origin, so it withholds the HMAC headers and the
	// download 401s. Best-effort and never a security input: it only ranks
	// addresses we already own.
	LastIP string `toml:"last_ip,omitempty"`
	// LastLocalAddr is OUR side of that same connection — the "<ipv4>:<port>"
	// socket-local address the device actually dialled on its last
	// authenticated request, taken from the socket and never from the Host
	// header (which a relay forwards untouched).
	//
	// It is the only address known to match the device's NVS svc_url, and the
	// firmware compares OTA origins against that by exact strcmp: hand it a
	// firmware_url on any other address of ours and it withholds the HMAC
	// headers, so /firmware/ 401s and — unlike the manifest gate — the version
	// gets poisoned on-device after three tries. Observed state, best-effort,
	// never a security input: it only ever selects among addresses we own.
	LastLocalAddr string `toml:"last_local_addr,omitempty"`
	// WiFiKnown is device-OBSERVED state, not configuration: the list of
	// networks the device remembers, by name only. It lives here beside
	// LastSeen rather than in ConfigPayload because nothing may ever push it
	// TO a device — it is only ever reported back FROM one, and putting it in
	// the payload would make it look settable.
	// A POINTER, so the two states stay distinct on disk: nil = the device
	// never reported (firmware predating the field), non-nil-but-empty = it
	// reported remembering none. A plain slice cannot express that in TOML —
	// `omitempty` drops both, and without it a nil slice encodes as `[]` —
	// and the distinction is exactly what set_wifi answers with ("supply a
	// password anyway" vs "this firmware cannot tell me").
	WiFiKnown *[]KnownNetwork `toml:"wifi_known,omitempty"`
}

type Pending struct {
	ConfigPayload
	CreatedAt time.Time `toml:"created_at"`
}

// Device is the full per-device record.
type Device struct {
	SchemaVersion int    `toml:"schema_version"`
	DeviceID      string `toml:"device_id"`
	// SerialNumber is the human-readable factory serial baked in the
	// device's eFuse BLOCK_USR_DATA (or the NVS dev override). Format:
	// "CWM-<SKU2>-<FAC3>-<YYWW4>-<SEQ6>-<C1>" — 24 chars. Empty on
	// devices that haven't yet sent the X-Tmon-Serial header (legacy /
	// pre-rev-2 firmware). Persisted but never authoritative — we
	// always trust the device's eFuse over what the broker remembers.
	SerialNumber string `toml:"serial_number,omitempty"`
	// HWSku is the 2-char hardware SKU the device reports (via the
	// X-Tmon-Sku header — the eFuse serial's SKU field, or the build-time
	// CONFIG_TMON_SKU for a unit with no factory serial). It is ALWAYS a
	// real hardware code; dev-ness is orthogonal and tracked via the
	// serial's FAC field (SerialIsDev), never the SKU. Stored separately
	// so MCP queries don't have to re-parse the serial. The broker NEVER
	// promotes a pending whose firmware_manifest_b64.sku conflicts with
	// this — the firmware would reject it anyway, this just spares the
	// round trip.
	HWSku string `toml:"hw_sku,omitempty"`
	// Channel is the device's OTA release track. "" / "stable" both mean
	// the stable track (the key is OMITTED on disk in that case); "dev"
	// means the rolling dev tag. Device-level (a sibling of hw_sku), NOT
	// part of the config payload — the firmware never sees it; the broker
	// uses it only to pick which GitHub asset to fetch. Always stored
	// canonical via normalizeChannel (trim+lowercase; "stable" → "").
	Channel string `toml:"channel,omitempty"`
	// BlockedFirmwareVersion is a per-device OTA tombstone: a version the
	// AUTO-discovery loop (ota.decide) must NOT re-stage. tokenmonitor_revert
	// writes the version the device is being reverted FROM here, so a canary
	// that the device rolled back is not immediately re-announced by the
	// newest-release scan (the device reports the old version, Active=old,
	// decide() sees published > Active and would otherwise re-stage the exact
	// bad release). Only the auto path honours it — manual set_device_pending /
	// publish targeted at the device still override. Cleared automatically on
	// /sync once the device reports a version STRICTLY NEWER than the tombstone
	// (a fixed release landed), so stale tombstones don't accumulate. Device-
	// level (sibling of Channel), NOT part of the config payload — the firmware
	// never sees it. Mirror of py/js blocked_firmware_version.
	BlockedFirmwareVersion string `toml:"blocked_firmware_version,omitempty"`
	// BrokerURLDropped is an operator-staged broker_url that was removed from
	// the pending without ever being sent, because the device turned out to
	// run firmware that resolves the broker by mDNS (see
	// BrokerURLPushedBelowFw). Kept so list_devices can say what happened to
	// the re-point instead of letting it vanish; cleared by the next staged
	// broker_url or a re-provision. Device-level, never on the wire.
	BrokerURLDropped string   `toml:"broker_url_dropped,omitempty"`
	Active           Active   `toml:"active"`
	Pending          *Pending `toml:"pending,omitempty"`
}

// BrokerURLPushedBelowFw is the firmware release where the broker's address
// stopped being configuration: from 1.0.1 the device resolves it by mDNS and
// adopts it on a response signature, so a broker_url in a /sync pending is
// sent only to firmware reporting a version BELOW this. See
// compat/README.md, "Legacy firmware compatibility".
const BrokerURLPushedBelowFw = "1.0.1"

// normalizeChannel canonicalises a release-channel string: trim +
// lowercase, kept verbatim. "" means AUTO (track derived from the serial);
// "stable" / "dev" are explicit pins, distinct from auto. Centralised so the
// registry, the OTA loop and the MCP tools agree on the canonical form.
// Mirror of JS normalizeChannel.
func normalizeChannel(c string) string {
	// "" means AUTO — the track is derived from the serial (dev unit → dev,
	// production → stable). "stable" / "dev" are explicit pins that override
	// the serial, kept verbatim so a "stable" pin stays distinct from auto.
	return strings.ToLower(strings.TrimSpace(c))
}

// SerialIsDev reports whether a factory serial denotes a DEVELOPMENT unit.
// Mirror of the firmware's tmon_serial_is_dev(): true iff the FAC field is
// "DEV". The canonical 24-char serial is "CWM-<SKU2>-<FAC3>-<YYWW4>-<SEQ6>-<C1>"
// (FAC is the 3rd dash-separated field); a blank-eFuse dev unit falls back to
// "DEV-<device_id>". Both the SIM serial and the tmon_dev_sn override bake
// FAC="DEV", so all dev paths land here. Case-insensitive; empty/unparseable
// → false (treated as a production/stable unit). Wire-identical across runtimes.
func SerialIsDev(serial string) bool {
	s := strings.ToUpper(strings.TrimSpace(serial))
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "DEV-") {
		return true
	}
	parts := strings.Split(s, "-")
	return len(parts) >= 3 && parts[2] == "DEV"
}

// EffectiveChannel returns the device's PRIMARY release track for display
// (list_devices, /info): an explicit channel override wins; otherwise it's
// derived from the serial (dev unit → "dev", production → "stable"). For OTA
// routing use CandidateChannels — a dev unit consumes BOTH tracks. Mirror of
// JS effectiveChannel.
func EffectiveChannel(dev *Device) string {
	if dev != nil && dev.Channel != "" {
		return dev.Channel
	}
	if dev != nil && SerialIsDev(dev.SerialNumber) {
		return "dev"
	}
	return "stable"
}

// CandidateChannels returns the release tracks the OTA loop must consider for
// a device, newest-wins across them. A dev unit (or a dev override) tracks the
// UNION of stable + dev so it never misses a stable build that is newer than
// the current dev tip (by SemVer, a final X.Y.Z is newer than X.Y.Z-dev.<ts>).
// A production unit, or an explicit stable override, tracks stable only.
// Mirror of JS candidateChannels.
func CandidateChannels(dev *Device) []string {
	override := ""
	if dev != nil {
		override = dev.Channel
	}
	if override == "stable" {
		return []string{"stable"}
	}
	if override == "dev" || (dev != nil && SerialIsDev(dev.SerialNumber)) {
		return []string{"stable", "dev"}
	}
	return []string{"stable"}
}

// Registry owns the on-disk store under devicesDir. Construct via New.
type Registry struct {
	dir string
}

func New(devicesDir string) (*Registry, error) {
	if devicesDir == "" {
		return nil, errors.New("registry: empty directory")
	}
	// 0o700: device TOMLs hold plaintext PSKs, so the directory must not be
	// group/other-readable. Mirrors the py/js stores (0700).
	if err := os.MkdirAll(devicesDir, 0o700); err != nil {
		return nil, fmt.Errorf("registry: mkdir %s: %w", devicesDir, err)
	}
	// Tighten an already-deployed directory created by an older broker with
	// the lax 0o755 mode. Best-effort: a chmod failure (e.g. not the owner)
	// must not stop the broker from starting.
	if err := os.Chmod(devicesDir, 0o700); err != nil && !os.IsNotExist(err) {
		// non-fatal; the data files themselves are still written 0o600.
		_ = err
	}
	return &Registry{dir: devicesDir}, nil
}

// Dir exposes the backing directory (useful for diagnostics).
func (r *Registry) Dir() string { return r.dir }

var deviceIDRe = regexp.MustCompile(`^[0-9a-f]{8}$`)

// ValidDeviceID enforces the 8-lowercase-hex shape derived from the
// ESP32 MAC. Centralised so HTTP handlers, MCP tools and the on-disk
// store all reject the same way.
func ValidDeviceID(id string) bool { return deviceIDRe.MatchString(id) }

func (r *Registry) path(deviceID string) string {
	return filepath.Join(r.dir, deviceID+".toml")
}

// ErrNotFound is returned when no record exists for a device. Callers
// distinguish first-poll-by-unknown-device (legacy mode) from
// configuration errors using this sentinel.
var ErrNotFound = errors.New("registry: device not found")

// withLock holds an exclusive flock for the duration of fn. The lock is on a
// sibling `.lock` file rather than the data file itself so we can rename(2)
// the data file atomically without invalidating the lock. It creates the lock
// file when missing, so a path an unauthenticated request can reach must rule
// out an unknown device first — see Load.
func (r *Registry) withLock(deviceID string, fn func(dataPath string) error) error {
	lockPath := r.path(deviceID) + ".lock"
	// 0o600: the lock file is empty but sits beside the PSK-bearing TOMLs;
	// keep the whole store owner-only. py/js use 0600 for their locks too.
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("registry: open lock %s: %w", lockPath, err)
	}
	defer lf.Close()
	if err := filelock.Lock(lf); err != nil {
		return fmt.Errorf("registry: flock %s: %w", lockPath, err)
	}
	defer filelock.Unlock(lf)
	return fn(r.path(deviceID))
}

// loadLocked reads the device file from disk. Caller must already hold
// the lock for deviceID. Returns ErrNotFound if the file is missing.
func (r *Registry) loadLocked(dataPath string) (*Device, error) {
	raw, err := os.ReadFile(dataPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("registry: read %s: %w", dataPath, err)
	}
	var dev Device
	if err := toml.Unmarshal(raw, &dev); err != nil {
		return nil, fmt.Errorf("registry: parse %s: %w", dataPath, err)
	}
	switch dev.SchemaVersion {
	case 0, 1, 2, SchemaVersion:
		// v0 = freshly-decoded zero value (no field set). v1 is the
		// pre-serial schema, v2 is pre-channel — all migrated
		// transparently: serial_number / hw_sku / channel stay
		// empty/default until populated, and the next save bumps the
		// stored schema_version to SchemaVersion.
	default:
		return nil, fmt.Errorf("registry: %s schema %d, expected %d", dataPath, dev.SchemaVersion, SchemaVersion)
	}
	// Canonicalise the channel so a hand-edited "STABLE"/"Dev" loads the
	// same as the broker would have written it.
	dev.Channel = normalizeChannel(dev.Channel)
	// Fold any legacy [providers] bool table into provider_modes so the
	// rest of the broker only ever sees the mode triple.
	migrateProviderModes(&dev.Active.ConfigPayload)
	if dev.Pending != nil {
		migrateProviderModes(&dev.Pending.ConfigPayload)
	}
	return &dev, nil
}

// saveLocked persists dev atomically: write to a tmp sibling, fsync,
// rename over the target. Caller must hold the lock.
func (r *Registry) saveLocked(dev *Device, dataPath string) error {
	if !ValidDeviceID(dev.DeviceID) {
		return fmt.Errorf("registry: invalid device_id %q", dev.DeviceID)
	}
	dev.SchemaVersion = SchemaVersion
	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(dev); err != nil {
		return fmt.Errorf("registry: encode %s: %w", dataPath, err)
	}
	// Read back what is about to replace the record. The encoder accepts
	// strings the parser rejects (invalid UTF-8), and a record that no longer
	// loads takes the device's PSK with it.
	if err := toml.Unmarshal(buf.Bytes(), new(Device)); err != nil {
		return fmt.Errorf("registry: refusing to save an unreadable %s: %w", dataPath, err)
	}
	tmp := dataPath + ".tmp"
	// 0o600: the file holds the plaintext PSK. py/js write 0600.
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("registry: create %s: %w", tmp, err)
	}
	// Defeat a permissive umask: O_CREATE's mode is AND-ed with ~umask, so
	// chmod the tmp file to the exact mode before it is renamed into place.
	if err := os.Chmod(tmp, 0o600); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("registry: chmod %s: %w", tmp, err)
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("registry: write %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("registry: fsync %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("registry: close %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, dataPath); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("registry: rename %s: %w", dataPath, err)
	}
	// Tighten an already-deployed store on every save: the directory and the
	// sibling .lock predate the data file and may have been created 0o755 /
	// 0o644 by an older broker. Best-effort — a chmod we don't own must not
	// fail the save (the data file itself is already 0o600 via the rename).
	_ = os.Chmod(r.dir, 0o700)
	_ = os.Chmod(dataPath+".lock", 0o600)
	return nil
}

// Load returns the device record. Returns ErrNotFound for unknown IDs, and for
// those it does not touch the lock: Load runs before authentication (it is how
// the PSK is found), so taking it would let anyone on the LAN fill the store
// with one lock file per invented device id.
func (r *Registry) Load(deviceID string) (*Device, error) {
	if !ValidDeviceID(deviceID) {
		return nil, fmt.Errorf("registry: invalid device_id %q", deviceID)
	}
	if _, err := os.Stat(r.path(deviceID)); errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	var out *Device
	err := r.withLock(deviceID, func(p string) error {
		d, err := r.loadLocked(p)
		out = d
		return err
	})
	return out, err
}

// Register creates a new device record with `active` populated from the
// supplied payload (version forced to 1). Fails if the device already
// exists — callers that want to overwrite must use SetActive explicitly.
//
// An optional release channel may be supplied as a trailing argument; it
// is stored device-level (a sibling of hw_sku, NOT part of the config
// payload) after canonicalisation. Mirrors the JS register() pulling
// `channel` off the incoming payload.
func (r *Registry) Register(deviceID string, active ConfigPayload, channel ...string) (*Device, error) {
	if !ValidDeviceID(deviceID) {
		return nil, fmt.Errorf("registry: invalid device_id %q", deviceID)
	}
	// The PSK is the whole of an enrolment. broker_url is optional: the device
	// resolves its broker by mDNS, so the record only keeps a last-known one.
	if active.PSKHex == "" {
		return nil, errors.New("registry: register requires psk_hex")
	}
	if _, err := hex.DecodeString(active.PSKHex); err != nil || len(active.PSKHex) != 64 {
		return nil, errors.New("registry: psk_hex must be 64 lowercase hex chars")
	}
	active.PSKHex = strings.ToLower(active.PSKHex)
	active.Version = 1
	ch := ""
	if len(channel) > 0 {
		ch = normalizeChannel(channel[0])
	}

	var out *Device
	err := r.withLock(deviceID, func(p string) error {
		if _, err := r.loadLocked(p); err == nil {
			return fmt.Errorf("registry: device %s already exists", deviceID)
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		dev := &Device{
			DeviceID: deviceID,
			Channel:  ch,
			Active:   Active{ConfigPayload: active},
		}
		if err := r.saveLocked(dev, p); err != nil {
			return err
		}
		out = dev
		return nil
	})
	return out, err
}

// SetPending stages a partial update. Behaviour:
//
//   - Build the new pending payload by mergingg `update` on top of the
//     current pending (if present) or active (if not). This way callers
//     can call SetPending repeatedly and each call just amends what's
//     already queued instead of dropping prior edits.
//   - version = max(active.Version, prior pending.Version) + 1, so the
//     device always sees a strictly newer number than what it last knew.
//   - If nothing is queued and the result is identical to active (no real
//     change), write no pending. But a queued pending is never withdrawn:
//     undoing it leaves a pending that equals active, under a new version,
//     to be delivered and promoted like any other.
//   - The WiFi network of the active record is not carried into a new pending:
//     the device was already sent there, and may have been moved since from its
//     own screen. A network still waiting in an unapplied pending is kept.
//
// The invariant behind that last point: a pending version number, once it may
// have been handed to a device, is never used again for different content.
// Withdrawing the pending would let the next staging take the same number
// (active.Version+1) — and the firmware's candidate probe compares only the
// number, as does the AES-GCM AAD, so a candidate the device still holds, or
// a captured blob, from the withdrawn pending would pass for the new one.
// Versions therefore only ever move forward: here, in DropPendingBrokerURL,
// through MaybePromote (active takes the pending's number) and through
// ReplaceActive (which carries the highest number forward).
//
// Returns the device record after the update for the caller to inspect.
func (r *Registry) SetPending(deviceID string, update ConfigPayload) (*Device, error) {
	if !ValidDeviceID(deviceID) {
		return nil, fmt.Errorf("registry: invalid device_id %q", deviceID)
	}
	if update.PSKHex != "" {
		if _, err := hex.DecodeString(update.PSKHex); err != nil || len(update.PSKHex) != 64 {
			return nil, errors.New("registry: psk_hex must be 64 lowercase hex chars")
		}
		update.PSKHex = strings.ToLower(update.PSKHex)
	}

	var out *Device
	err := r.withLock(deviceID, func(p string) error {
		dev, err := r.loadLocked(p)
		if err != nil {
			return err
		}

		var base ConfigPayload
		if dev.Pending != nil {
			base = dev.Pending.ConfigPayload
		} else {
			base = dev.Active.ConfigPayload
		}
		merged := mergePayload(base, update)
		if update.BrokerURL != "" {
			dev.BrokerURLDropped = "" // a new re-point supersedes the old report
		}

		nextVersion := dev.Active.Version + 1
		if dev.Pending != nil && dev.Pending.Version >= nextVersion {
			nextVersion = dev.Pending.Version + 1
		}
		merged.Version = nextVersion

		if dev.Pending == nil && payloadEquivalent(merged, dev.Active.ConfigPayload) && !movedOff(dev, update.WiFiSSID) {
			// Nothing queued, nothing to change: no version was handed out.
		} else {
			// After the comparison above, never before: without its SSID an
			// unchanged payload would differ from active and stage a version
			// that changes nothing.
			if dev.Pending == nil && update.WiFiSSID == "" {
				merged.WiFiSSID, merged.WiFiPass = "", ""
			}
			dev.Pending = &Pending{
				ConfigPayload: merged,
				CreatedAt:     time.Now().UTC(),
			}
		}
		if err := r.saveLocked(dev, p); err != nil {
			return err
		}
		out = dev
		return nil
	})
	return out, err
}

// movedOff reports whether ssid was asked for and the device says it last used
// another network. It lists the networks it remembers most-recent first, so
// asking for the recorded one is then a real change, not a repeat.
func movedOff(dev *Device, ssid string) bool {
	known := dev.Active.WiFiKnown
	return ssid != "" && known != nil && len(*known) > 0 && (*known)[0].SSID != ssid
}

// DropPendingBrokerURL removes an operator-staged broker_url from the pending
// (one that differs from the active record's) and remembers it in
// BrokerURLDropped. The /sync handler calls it when the device asking turns
// out not to be legacy firmware: the address would never be sent, and leaving
// it queued would promote it into the active record as if the device had
// taken it.
//
// The pending survives with its version bumped, even when the address was all
// it held. The bump is what retires a candidate the device may already have
// stored from the version that carried the address — the firmware's probe
// compares only the version number, so reusing it (now, or for the next
// staging) would let that stale candidate be promoted, address included.
//
// observedVersion is the config version the device reports. When it equals
// the pending's, the device already applied this pending — address included,
// back when it was still legacy — and upgraded before acknowledging it;
// nothing is dropped, so the acknowledgement promotes it as usual (dropping
// would also strand a PSK rotation the device has already taken).
// Returns the dropped URL, "" when there was none.
func (r *Registry) DropPendingBrokerURL(deviceID string, observedVersion uint32) (string, error) {
	if !ValidDeviceID(deviceID) {
		return "", fmt.Errorf("registry: invalid device_id %q", deviceID)
	}
	dropped := ""
	err := r.withLock(deviceID, func(p string) error {
		dev, err := r.loadLocked(p)
		if err != nil {
			return err
		}
		if dev.Pending == nil || dev.Pending.BrokerURL == "" || dev.Pending.BrokerURL == dev.Active.BrokerURL {
			return nil
		}
		if dev.Pending.Version == observedVersion {
			return nil
		}
		dropped = dev.Pending.BrokerURL
		dev.BrokerURLDropped = dropped
		dev.Pending.BrokerURL = dev.Active.BrokerURL
		dev.Pending.Version++
		return r.saveLocked(dev, p)
	})
	if err != nil {
		return "", err
	}
	return dropped, nil
}

// ReplaceActive overwrites a device's active config in place, preserving ALL
// device-level metadata (serial, SKU, channel, OTA tombstones, reported
// settings, …) and clearing any pending update. Version is reset to 1.
//
// Unlike SetPending, this is for a physical RE-PROVISION (the user re-ran
// /tokenmonitor:configure after wiping NVS): the device has ALREADY applied the
// new broker_url+psk locally and proved physical presence with the pairing code,
// so the broker must simply converge its active record. Queueing a pending here
// (the old behaviour) left an update the wiped device could neither decrypt (it
// is sealed with the OLD psk) nor promote (the device reports config version 0,
// never matching the pending's version) — a perpetual, stuck pending. See #8.
//
// The device must already exist (ErrNotFound bubbles up; callers register new
// devices via Register).
func (r *Registry) ReplaceActive(deviceID string, active ConfigPayload, channel ...string) (*Device, error) {
	if !ValidDeviceID(deviceID) {
		return nil, fmt.Errorf("registry: invalid device_id %q", deviceID)
	}
	if active.PSKHex == "" {
		return nil, errors.New("registry: replace requires psk_hex")
	}
	if _, err := hex.DecodeString(active.PSKHex); err != nil || len(active.PSKHex) != 64 {
		return nil, errors.New("registry: psk_hex must be 64 lowercase hex chars")
	}
	active.PSKHex = strings.ToLower(active.PSKHex)

	var out *Device
	err := r.withLock(deviceID, func(p string) error {
		dev, err := r.loadLocked(p)
		if err != nil {
			return err
		}
		// The version is carried forward, never reset: the highest number
		// this record ever used (active, or a pending that may have been
		// handed out). A re-provisioned device that kept its NVS still
		// reports its old config version, and may still hold a candidate; a
		// record restarted at 1 would stage its next pending under a number
		// the device already knows — promoted on the spot by MaybePromote
		// without ever being applied, or matched by the stale candidate. See
		// SetPending for the invariant.
		active.Version = dev.Active.Version
		if dev.Pending != nil && dev.Pending.Version > active.Version {
			active.Version = dev.Pending.Version
		}
		if active.Version == 0 {
			active.Version = 1
		}
		// Carry over device-reported OTA state from the existing active record:
		// FirmwareVersion (the running image the device last reported) and
		// MinSecureVersion (the anti-rollback floor). The provisioning payload
		// leaves these zero, so a wholesale replace would reset the floor to 0
		// and weaken anti-rollback until the device next reports. LastSeen is
		// device-observation state too, so keep it rather than reset freshness.
		prev := dev.Active
		active.FirmwareVersion = prev.FirmwareVersion
		active.MinSecureVersion = prev.MinSecureVersion
		// WiFiKnown is device-observation state like LastSeen, so a
		// re-provision keeps it: the device still remembers the same networks
		// and has no reason to re-report them just because the broker record
		// was replaced.
		dev.Active = Active{ConfigPayload: active, LastSeen: prev.LastSeen,
			LastIP: prev.LastIP, LastLocalAddr: prev.LastLocalAddr,
			WiFiKnown: prev.WiFiKnown}
		dev.Pending = nil
		dev.BrokerURLDropped = ""
		if len(channel) > 0 {
			dev.Channel = normalizeChannel(channel[0])
		}
		if err := r.saveLocked(dev, p); err != nil {
			return err
		}
		out = dev
		return nil
	})
	return out, err
}

// ReportedSettings carries the device-owned display settings a device reports
// via POST /device/{id}/settings (see compat/SETTINGS_REPORT.md). Each field
// is a pointer so a nil means "device did not report this — leave it".
type ReportedSettings struct {
	ThemeMode           *string
	BrDay               *uint8
	BrNight             *uint8
	Vol                 *uint8
	AutorotateEnabled   *bool
	AutorotateIntervalS *uint16
	PetEnabled          *bool
	PanelEnabled        *bool
	PetSpecies          *uint8
	PetName             *string
	// WiFiKnown is the device's remembered-networks list — NAMES ONLY, never
	// passwords. It exists so "switch to the office WiFi" can know, before it
	// is sent, whether it needs to ask the user for a password. nil means the
	// device did not report it (older firmware); an empty non-nil slice means
	// it reported having none.
	WiFiKnown []KnownNetwork
}

// KnownNetwork is one entry of a device's remembered-networks list as
// reported over POST /device/{id}/settings. It carries no credential.
//
// Verified is false for a network whose credentials have never reached
// GOT_IP, which changes what an operator should be told: switching to one
// may simply fail. Open marks a network that cannot be switched to remotely
// at all — the device never auto-joins an open network, because an SSID
// alone is trivially impersonated (compat/WIFI_STORE.md §8).
type KnownNetwork struct {
	SSID     string `json:"ssid"     toml:"ssid"`
	Verified bool   `json:"verified" toml:"verified"`
	Open     bool   `json:"open"     toml:"open"`
}

// applyReported overlays the reported device-owned fields onto a payload,
// clamping numeric ranges and ignoring an unknown theme_mode. Returns true if
// any field actually changed. Only display settings are touched — operator-
// owned fields (providers, city, firmware, psk, ...) are never affected.
func applyReported(p *ConfigPayload, s ReportedSettings) bool {
	changed := false
	if s.ThemeMode != nil {
		switch *s.ThemeMode {
		case "day", "night", "auto":
			if p.ThemeMode != *s.ThemeMode {
				p.ThemeMode = *s.ThemeMode
				changed = true
			}
		}
	}
	clampSet := func(dst **uint8, v uint8, lo, hi uint8) {
		if v < lo {
			v = lo
		}
		if v > hi {
			v = hi
		}
		if *dst == nil || **dst != v {
			nv := v
			*dst = &nv
			changed = true
		}
	}
	if s.BrDay != nil {
		clampSet(&p.BrDay, *s.BrDay, 10, 100)
	}
	if s.BrNight != nil {
		clampSet(&p.BrNight, *s.BrNight, 5, 100)
	}
	if s.Vol != nil {
		clampSet(&p.Vol, *s.Vol, 0, 100)
	}
	if s.AutorotateEnabled != nil {
		if p.AutorotateEnabled == nil || *p.AutorotateEnabled != *s.AutorotateEnabled {
			v := *s.AutorotateEnabled
			p.AutorotateEnabled = &v
			changed = true
		}
	}
	if s.AutorotateIntervalS != nil {
		v := *s.AutorotateIntervalS
		if v < 1 {
			v = 1
		}
		if v > 300 {
			v = 300
		}
		if p.AutorotateIntervalS == nil || *p.AutorotateIntervalS != v {
			nv := v
			p.AutorotateIntervalS = &nv
			changed = true
		}
	}
	if s.PetEnabled != nil {
		if p.PetEnabled == nil || *p.PetEnabled != *s.PetEnabled {
			v := *s.PetEnabled
			p.PetEnabled = &v
			changed = true
		}
	}
	if s.PanelEnabled != nil {
		if p.PanelEnabled == nil || *p.PanelEnabled != *s.PanelEnabled {
			v := *s.PanelEnabled
			p.PanelEnabled = &v
			changed = true
		}
	}
	if s.PetSpecies != nil {
		// Clamp to the species enum 0..9 like every other numeric field.
		// Absence (nil) is handled by the caller — the device omits the
		// field until it has picked a species, so no sentinel is stored.
		clampSet(&p.PetSpecies, *s.PetSpecies, 0, 9)
	}
	if s.PetName != nil {
		name := textutil.ClipRunes(*s.PetName, 15)
		if p.PetName != name {
			p.PetName = name
			changed = true
		}
	}
	return changed
}

// ReportSettings applies device-reported display settings to the stored config
// WITHOUT bumping the version. The device is the authority for these fields
// (the user sets them on the screen), so the broker mirrors them into Active —
// and into a queued Pending, if any, so an in-flight OTA/config change does not
// re-introduce the stale value on promotion. See compat/SETTINGS_REPORT.md.
func (r *Registry) ReportSettings(deviceID string, s ReportedSettings) (*Device, error) {
	if !ValidDeviceID(deviceID) {
		return nil, fmt.Errorf("registry: invalid device_id %q", deviceID)
	}
	var out *Device
	err := r.withLock(deviceID, func(p string) error {
		dev, err := r.loadLocked(p)
		if err != nil {
			return err
		}
		changed := applyReported(&dev.Active.ConfigPayload, s)
		// Observed state, replaced wholesale rather than merged: the device
		// is the only authority on what it remembers, and a network it has
		// forgotten must disappear here too, or set_wifi would keep offering
		// a password-free switch to something that is no longer stored. A nil
		// report (firmware too old to send the list) leaves the last known
		// one alone instead of erasing it.
		if s.WiFiKnown != nil &&
			(dev.Active.WiFiKnown == nil || !sameKnownNetworks(*dev.Active.WiFiKnown, s.WiFiKnown)) {
			reported := s.WiFiKnown
			dev.Active.WiFiKnown = &reported
			changed = true
		}
		if dev.Pending != nil {
			// Keep the queued pending in sync too, but never let it collapse
			// to "no change" here — that is MaybePromote's job.
			changed = applyReported(&dev.Pending.ConfigPayload, s) || changed
		}
		if changed {
			if err := r.saveLocked(dev, p); err != nil {
				return err
			}
		}
		out = dev
		return nil
	})
	return out, err
}

// sameKnownNetworks compares two remembered-networks lists, order included.
// Order carries meaning — the device reports most-recently-used first, which
// is the order a later roam will try — so a reordering is a real change and
// must be saved, not treated as noise.
func sameKnownNetworks(a, b []KnownNetwork) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// MaybePromote moves pending → active when the device proves it has
// applied the candidate. Promotion happens when observedVersion
// matches pending.Version AND either:
//
//  1. usedPendingPSK == true — the device signed with the pending PSK,
//     which proves the new key works (mandatory for key rotations); or
//  2. the pending payload does NOT rotate the PSK (active.PSKHex ==
//     pending.PSKHex) — there is no new key to prove, so the version
//     header on a valid signature with the active PSK is sufficient.
//
// The second branch closes a footgun where city-only / brightness-only
// / theme-only pending updates would never be promoted because the
// device never gets a chance to sign with a "pending" PSK distinct
// from the active one.
//
// Returns promoted=true when the registry was updated. When pending is
// absent, returns (false, nil) regardless of the other arguments.
func (r *Registry) MaybePromote(deviceID string, observedVersion uint32, usedPendingPSK bool) (bool, error) {
	if !ValidDeviceID(deviceID) {
		return false, fmt.Errorf("registry: invalid device_id %q", deviceID)
	}
	promoted := false
	err := r.withLock(deviceID, func(p string) error {
		dev, err := r.loadLocked(p)
		if err != nil {
			return err
		}
		if dev.Pending == nil {
			return nil
		}
		if observedVersion != dev.Pending.Version {
			return nil
		}
		// Allow promotion without a pending-PSK signature only when the
		// rotation does not actually change the PSK.
		if !usedPendingPSK && dev.Pending.PSKHex != dev.Active.PSKHex {
			return nil
		}
		promotedPayload := dev.Pending.ConfigPayload
		// The device has applied this payload, so the WiFi password has done
		// its one job and now lives in the device's own store. Dropping it
		// here is what keeps the registry from accumulating every network
		// credential the fleet was ever handed. The SSID stays: it is not a
		// secret, and it is genuinely useful to see which network a device is
		// meant to be on. See the note on ConfigPayload.WiFiPass.
		promotedPayload.WiFiPass = ""
		// A pending that did not move the device says nothing about its
		// network, so the last one it was sent to stands.
		if promotedPayload.WiFiSSID == "" {
			promotedPayload.WiFiSSID = dev.Active.WiFiSSID
		}
		dev.Active = Active{
			ConfigPayload: promotedPayload,
			LastSeen:      time.Now().UTC(),
			LastIP:        dev.Active.LastIP,
			LastLocalAddr: dev.Active.LastLocalAddr,
			// Observed state survives a config promote untouched — the device
			// reports it on its own cadence and a promote knows nothing about
			// it. Without this the list would be wiped on every promote and
			// set_wifi would fall back to asking for a password it has.
			WiFiKnown: dev.Active.WiFiKnown,
		}
		dev.Pending = nil
		promoted = true
		return r.saveLocked(dev, p)
	})
	return promoted, err
}

// Touch updates active.LastSeen (and active.LastIP) without changing any
// config. Called after every successful HMAC verification so list_devices can
// show freshness. Silently no-ops on ErrNotFound — a legacy device polling
// without X-Tmon-Device shouldn't be auto-registered.
//
// remoteAddr is the request's source, "host:port" or a bare host; anything
// that is not a usable IPv4 literal leaves the recorded address alone rather
// than clearing it, so a request arriving over IPv6 or loopback does not erase
// the LAN address a later OTA wants to match against.
//
// localAddr is our own side of the connection, "<ipv4>:<port>" — what the
// device dialled. Same rule: a value we cannot read leaves the last good one
// in place, because a stale broker origin still beats guessing among this
// host's interfaces.
func (r *Registry) Touch(deviceID, remoteAddr, localAddr string) error {
	if !ValidDeviceID(deviceID) {
		return fmt.Errorf("registry: invalid device_id %q", deviceID)
	}
	ip := remoteIPv4(remoteAddr)
	local := localIPv4Port(localAddr)
	return r.withLock(deviceID, func(p string) error {
		dev, err := r.loadLocked(p)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			return err
		}
		dev.Active.LastSeen = time.Now().UTC()
		if ip != "" {
			dev.Active.LastIP = ip
		}
		if local != "" {
			dev.Active.LastLocalAddr = local
		}
		return r.saveLocked(dev, p)
	})
}

// localIPv4Port normalises a socket-local address to "<ipv4>:<port>",
// returning "" for anything unusable. An IPv4-mapped address
// ("::ffff:192.168.1.28", what a dual-stack listener reports) is unwrapped so a
// broker bound to "::" records the same string as one bound to "0.0.0.0" — the
// same normalisation auth.ResponseSigHost applies, and the device compares this
// origin by exact string match, so the two must not disagree.
func localIPv4Port(addr string) string {
	if addr == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return ""
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	v4 := ip.To4()
	if v4 == nil {
		return ""
	}
	// A loopback address is real for a broker and device on the same host, but
	// it is never the address a device on the LAN dialled; recording it would
	// hand out a firmware_url pointing at the device itself.
	if v4.IsLoopback() || v4.IsUnspecified() {
		return ""
	}
	return net.JoinHostPort(v4.String(), port)
}

// remoteIPv4 extracts the IPv4 literal from an http.Request RemoteAddr,
// returning "" for anything else (IPv6, a unix socket, a malformed value).
func remoteIPv4(remoteAddr string) string {
	if remoteAddr == "" {
		return ""
	}
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	v4 := ip.To4()
	if v4 == nil {
		return ""
	}
	// Loopback is not a device on the LAN, and recording it would replace the
	// address a later OTA wants to match its own interfaces against.
	if v4.IsLoopback() {
		return ""
	}
	return v4.String()
}

// SetSerial persists the X-Tmon-Serial / X-Tmon-Sku headers reported by
// the device on /sync. Non-destructive: if either string is empty the
// existing value is kept (a v2 broker can rendezvous with a v1
// firmware that doesn't send the header without losing the serial it
// already knew). Returns silently for unknown devices — the headers
// arrived together with an authenticated request, so unknown-device
// means a race with a fresh registration, not a header forgery.
func (r *Registry) SetSerial(deviceID, serial, sku string) error {
	if !ValidDeviceID(deviceID) {
		return fmt.Errorf("registry: invalid device_id %q", deviceID)
	}
	return r.withLock(deviceID, func(p string) error {
		dev, err := r.loadLocked(p)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			return err
		}
		changed := false
		if serial != "" && serial != dev.SerialNumber {
			dev.SerialNumber = serial
			changed = true
		}
		if sku != "" && sku != dev.HWSku {
			dev.HWSku = sku
			changed = true
		}
		if !changed {
			return nil
		}
		return r.saveLocked(dev, p)
	})
}

// SetChannel persists the device's OTA release track ("" / "stable" vs
// "dev"). Device-level (like SetSerial), applied immediately — it only
// steers which GitHub asset the OTA loop fetches; the firmware never sees
// it. The value is canonicalised via normalizeChannel; the file is
// re-written only when the channel actually changes. Unknown devices are
// silently ignored. Mirror of JS setChannel.
func (r *Registry) SetChannel(deviceID, channel string) error {
	if !ValidDeviceID(deviceID) {
		return fmt.Errorf("registry: invalid device_id %q", deviceID)
	}
	norm := normalizeChannel(channel)
	return r.withLock(deviceID, func(p string) error {
		dev, err := r.loadLocked(p)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			return err
		}
		if norm == dev.Channel {
			return nil
		}
		dev.Channel = norm
		return r.saveLocked(dev, p)
	})
}

// SetActiveFirmwareVersion records the running firmware version the
// device reported via the X-Tmon-Fw-Version header on /sync. Persisting it
// to Active.FirmwareVersion is what lets the OTA auto-discovery loop
// (ota.decide keys off Active.FirmwareVersion) see what the device is
// ACTUALLY running — including after a canary revert, so it stops
// re-staging the release the device just rolled back from.
//
// Only-on-change: the file is rewritten only when the reported version
// differs from what's stored, keeping the 60s poll from churning the
// TOML while still surviving broker restarts. Empty `version` is a no-op.
// Unknown devices are silently ignored (the header arrived on an already
// authenticated request, so unknown-device means a race with a fresh
// registration, not a forgery). When `logger` is non-nil, logs once on
// each change. Mirror of SetChannel's only-on-change pattern.
func (r *Registry) SetActiveFirmwareVersion(deviceID, version string, logger *log.Logger) error {
	if !ValidDeviceID(deviceID) {
		return fmt.Errorf("registry: invalid device_id %q", deviceID)
	}
	if version == "" {
		return nil
	}
	return r.withLock(deviceID, func(p string) error {
		dev, err := r.loadLocked(p)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			return err
		}
		if dev.Active.FirmwareVersion == version {
			return nil
		}
		dev.Active.FirmwareVersion = version
		if err := r.saveLocked(dev, p); err != nil {
			return err
		}
		if logger != nil {
			logger.Printf("device %s running firmware %s", deviceID, version)
		}
		return nil
	})
}

// SetBlockedFirmwareVersion records (or clears, when version is empty) a
// per-device OTA tombstone: a firmware version the auto-discovery loop must
// not re-stage. Written by tokenmonitor_revert with the version the device is
// being reverted FROM. Unknown devices are silently ignored. Mirror of the
// py/js stores.
func (r *Registry) SetBlockedFirmwareVersion(deviceID, version string) error {
	if !ValidDeviceID(deviceID) {
		return fmt.Errorf("registry: invalid device_id %q", deviceID)
	}
	return r.withLock(deviceID, func(p string) error {
		dev, err := r.loadLocked(p)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			return err
		}
		if dev.BlockedFirmwareVersion == version {
			return nil
		}
		dev.BlockedFirmwareVersion = version
		return r.saveLocked(dev, p)
	})
}

// RecordMinSV mirrors the anti-rollback floor the device reports in
// X-Tmon-Min-Sv. It FOLLOWS the device, including downwards.
//
// It used to be monotonic here, on the reasoning that a spoofed-high value
// could only lock a device out of downgrades. That stopped being true once the
// broker began refusing to stage a manifest whose floor sits below the
// device's (ota.PredictDeviceGate): a mirror that is stale-high now blocks
// legitimate updates too, and the operator sees a refusal citing a floor the
// device does not actually have.
//
// Following the device is safe. tmon_min_sv is the device's own state and the
// device enforces it regardless of what it told us; the header is unsigned
// metadata by contract (compat/SECURITY.md), so a lie here cannot make the
// device install anything it would otherwise refuse — it can only make the
// broker offer something the device then rejects, which is the pre-existing
// behaviour for every unsigned header. Monotonicity is still enforced where it
// belongs: mergePayload refuses to LOWER the floor via a pushed config.
func (r *Registry) RecordMinSV(deviceID string, sv uint32) error {
	if !ValidDeviceID(deviceID) {
		return fmt.Errorf("registry: invalid device_id %q", deviceID)
	}
	return r.withLock(deviceID, func(p string) error {
		dev, err := r.loadLocked(p)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil
			}
			return err
		}
		if sv == dev.Active.MinSecureVersion {
			return nil
		}
		dev.Active.MinSecureVersion = sv
		return r.saveLocked(dev, p)
	})
}

// PSKsFor returns the active PSK and, when a pending config carries a
// PSK change, the pending PSK too. Either may be nil if the
// corresponding hex is unset (pending often has no PSK change). The
// caller fed both to auth.VerifyMulti.
func (r *Registry) PSKsFor(deviceID string) (active, pending []byte, err error) {
	dev, err := r.Load(deviceID)
	if err != nil {
		return nil, nil, err
	}
	if dev.Active.PSKHex != "" {
		active, err = hex.DecodeString(dev.Active.PSKHex)
		if err != nil {
			return nil, nil, fmt.Errorf("registry: decode active psk: %w", err)
		}
	}
	// Only surface pending PSK when it actually differs from active —
	// SetPending merges fields from active into pending for convenience,
	// so pending.PSKHex is non-empty even on pure city/brightness changes.
	// Returning it would waste a verifier round-trip and, worse, hide a
	// MaybePromote that triggered for the wrong reason.
	if dev.Pending != nil && dev.Pending.PSKHex != "" && dev.Pending.PSKHex != dev.Active.PSKHex {
		pending, err = hex.DecodeString(dev.Pending.PSKHex)
		if err != nil {
			return nil, nil, fmt.Errorf("registry: decode pending psk: %w", err)
		}
	}
	return active, pending, nil
}

// ListDeviceIDs returns just the device_id slugs found on disk, sorted
// ascending. Cheaper than List for callers that only need IDs (e.g. the
// mDNS advertiser populating the TXT `devs=` record). Parse failures
// don't abort the scan — the file might still belong to a valid device
// the next time around, and a partial list is more useful than none.
func (r *Registry) ListDeviceIDs() ([]string, error) {
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return nil, fmt.Errorf("registry: readdir %s: %w", r.dir, err)
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".toml") {
			continue
		}
		id := strings.TrimSuffix(name, ".toml")
		if !ValidDeviceID(id) {
			continue
		}
		out = append(out, id)
	}
	sort.Strings(out)
	return out, nil
}

// List returns all device records, sorted by device_id ascending. Skips
// files that fail to parse but surfaces the first error encountered so
// the caller can log it.
func (r *Registry) List() ([]*Device, error) {
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return nil, fmt.Errorf("registry: readdir %s: %w", r.dir, err)
	}
	out := make([]*Device, 0, len(entries))
	var firstErr error
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".toml") {
			continue
		}
		id := strings.TrimSuffix(name, ".toml")
		if !ValidDeviceID(id) {
			continue
		}
		dev, err := r.Load(id)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		out = append(out, dev)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID < out[j].DeviceID })
	return out, firstErr
}

// mergePayload copies fields from `upd` onto `base` only when `upd`
// holds a non-zero value, except for Providers and the Autorotate
// pointers which are merged when non-nil. This is what makes partial
// updates idempotent: "no opinion" stays as "no opinion".
func mergePayload(base, upd ConfigPayload) ConfigPayload {
	out := base
	// WiFi moves as a PAIR, always. A password belongs to one SSID, so a new
	// SSID takes the update's password even when that is empty ("switch to a
	// network you already remember") — carrying the previous SSID's password
	// forward would ship the wrong credential for the new network. Keyed on
	// the SSID because a bare password with no SSID has nothing to apply to.
	if upd.WiFiSSID != "" {
		out.WiFiSSID = upd.WiFiSSID
		out.WiFiPass = upd.WiFiPass
	}
	if upd.BrokerURL != "" {
		out.BrokerURL = upd.BrokerURL
	}
	if upd.PSKHex != "" {
		out.PSKHex = upd.PSKHex
	}
	if upd.City != "" {
		out.City = upd.City
	}
	if upd.BrDay != nil {
		v := *upd.BrDay
		out.BrDay = &v
	}
	if upd.BrNight != nil {
		v := *upd.BrNight
		out.BrNight = &v
	}
	if upd.Vol != nil {
		v := *upd.Vol
		out.Vol = &v
	}
	// Providers (legacy bool) and ProviderModes are merged via the mode
	// set; a bool-only update is lifted so the canonical field wins.
	if upd.ProviderModes != nil {
		pm := *upd.ProviderModes
		out.ProviderModes = &pm
		out.Providers = nil
	} else if upd.Providers != nil {
		out.ProviderModes = providerSetToModes(upd.Providers)
		out.Providers = nil
	}
	if upd.AutorotateEnabled != nil {
		v := *upd.AutorotateEnabled
		out.AutorotateEnabled = &v
	}
	if upd.AutorotateIntervalS != nil {
		v := *upd.AutorotateIntervalS
		out.AutorotateIntervalS = &v
	}
	if upd.ThemeMode != "" {
		out.ThemeMode = upd.ThemeMode
	}
	if upd.PetEnabled != nil {
		v := *upd.PetEnabled
		out.PetEnabled = &v
	}
	if upd.PanelEnabled != nil {
		v := *upd.PanelEnabled
		out.PanelEnabled = &v
	}
	if upd.PetSpecies != nil {
		v := *upd.PetSpecies
		out.PetSpecies = &v
	}
	if upd.PetName != "" {
		out.PetName = upd.PetName
	}
	if upd.GeminiModels != nil {
		// Copy so callers can't mutate the stored slice afterwards.
		m := make([]string, len(upd.GeminiModels))
		copy(m, upd.GeminiModels)
		out.GeminiModels = m
	}
	if upd.LogEnabled != nil {
		v := *upd.LogEnabled
		out.LogEnabled = &v
	}
	if upd.FirmwareURL != "" {
		out.FirmwareURL = upd.FirmwareURL
	}
	if upd.FirmwareSHA256 != "" {
		out.FirmwareSHA256 = upd.FirmwareSHA256
	}
	if upd.FirmwareVersion != "" {
		out.FirmwareVersion = upd.FirmwareVersion
	}
	// Manifest pair and anti-rollback floor — same partial-update rule
	// as the rest: a missing field means "no opinion", an empty
	// explicit override falls back to the default zero value. We
	// merge both b64 fields independently rather than treating them
	// as a unit so a follow-up rotation can drop the sig in isolation
	// while keeping the manifest text for audit. The device's
	// `gate_manifest` is what enforces the pair-or-fail rule.
	if upd.FirmwareManifestB64 != "" {
		out.FirmwareManifestB64 = upd.FirmwareManifestB64
	}
	if upd.FirmwareManifestSigB64 != "" {
		out.FirmwareManifestSigB64 = upd.FirmwareManifestSigB64
	}
	// Anti-rollback is monotonic: a merge can only raise the floor,
	// never lower it. This matches the firmware-side invariant on
	// tmon_min_sv (refuses any decrease).
	if upd.MinSecureVersion > out.MinSecureVersion {
		out.MinSecureVersion = upd.MinSecureVersion
	}
	return out
}

func payloadEquivalent(a, b ConfigPayload) bool {
	// WiFiPass is compared even though a promoted Active always has it empty.
	// That asymmetry is the point: re-staging the SSID the device is already
	// on, WITH a password, is how an operator fixes a network whose password
	// changed. Comparing the SSID alone would call that a no-op and silently
	// drop the fix.
	if a.BrokerURL != b.BrokerURL ||
		a.PSKHex != b.PSKHex ||
		a.WiFiSSID != b.WiFiSSID ||
		a.WiFiPass != b.WiFiPass ||
		a.City != b.City ||
		a.ThemeMode != b.ThemeMode ||
		a.PetName != b.PetName ||
		a.FirmwareURL != b.FirmwareURL ||
		a.FirmwareSHA256 != b.FirmwareSHA256 ||
		a.FirmwareVersion != b.FirmwareVersion ||
		a.FirmwareManifestB64 != b.FirmwareManifestB64 ||
		a.FirmwareManifestSigB64 != b.FirmwareManifestSigB64 ||
		a.MinSecureVersion != b.MinSecureVersion {
		return false
	}
	if !ptrU8Equal(a.BrDay, b.BrDay) {
		return false
	}
	if !ptrU8Equal(a.BrNight, b.BrNight) {
		return false
	}
	if !ptrU8Equal(a.Vol, b.Vol) {
		return false
	}
	if (a.ProviderModes == nil) != (b.ProviderModes == nil) {
		return false
	}
	if a.ProviderModes != nil && *a.ProviderModes != *b.ProviderModes {
		return false
	}
	if !ptrBoolEqual(a.AutorotateEnabled, b.AutorotateEnabled) {
		return false
	}
	if !ptrU16Equal(a.AutorotateIntervalS, b.AutorotateIntervalS) {
		return false
	}
	if !ptrBoolEqual(a.PetEnabled, b.PetEnabled) {
		return false
	}
	if !ptrBoolEqual(a.PanelEnabled, b.PanelEnabled) {
		return false
	}
	if !ptrBoolEqual(a.LogEnabled, b.LogEnabled) {
		return false
	}
	if !ptrU8Equal(a.PetSpecies, b.PetSpecies) {
		return false
	}
	if !strSliceEqual(a.GeminiModels, b.GeminiModels) {
		return false
	}
	return true
}

func strSliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func ptrBoolEqual(a, b *bool) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	return a == nil || *a == *b
}

func ptrU8Equal(a, b *uint8) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	return a == nil || *a == *b
}

func ptrU16Equal(a, b *uint16) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	return a == nil || *a == *b
}
