"""Per-device TOML registry with flock(2) interprocess safety.

Wire-compatible with tokenmonitor-mcp/internal/registry/registry.go (BurntSushi/toml).
"""

from __future__ import annotations

import errno
import fcntl
import ipaddress
import os
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import tomli_w
import tomllib

# v2 adds serial_number, hw_sku, firmware_manifest_*, min_secure_version.
# v3 adds device.channel (release track: "" / "stable" vs "dev") — a
# device-level attribute (like serial_number / hw_sku), NOT a config
# payload field. The firmware never sees it; the broker uses it only to
# pick which GitHub asset to fetch. v0/v1/v2 files load with channel=""
# (== stable) and are re-serialised as v3 on the next save.
SCHEMA_VERSION = 3

_DEVICE_ID_RE = re.compile(r"^[0-9a-f]{8}$")


def valid_device_id(device_id: str) -> bool:
    return bool(_DEVICE_ID_RE.fullmatch(device_id))


def normalize_channel(c: str | None) -> str:
    """Canonicalise a release-channel string.

    Trim + lowercase, kept verbatim. "" means AUTO (the track is derived from
    the serial: dev unit -> dev, production -> stable). "stable" / "dev" are
    explicit pins that override the serial, distinct from auto. Mirror of JS
    normalizeChannel.
    """
    return str(c or "").strip().lower()


def serial_is_dev(serial: str | None) -> bool:
    """Report whether a factory serial denotes a DEVELOPMENT unit.

    Mirror of the firmware's tmon_serial_is_dev(): true iff the FAC field is
    "DEV". The canonical 24-char serial is
    "CWM-<SKU2>-<FAC3>-<YYWW4>-<SEQ6>-<C1>" (FAC is the 3rd dash-separated
    field); a blank-eFuse dev unit falls back to "DEV-<device_id>". Both the
    SIM serial and the tmon_dev_sn override bake FAC="DEV", so all dev paths
    land here. Case-insensitive; empty/unparseable -> False (treated as a
    production/stable unit). Wire-identical across runtimes.
    """
    s = str(serial or "").strip().upper()
    if not s:
        return False
    if s.startswith("DEV-"):
        return True
    parts = s.split("-")
    return len(parts) >= 3 and parts[2] == "DEV"


def effective_channel(dev: "Device | None") -> str:
    """Return the device's PRIMARY release track for display.

    An explicit channel override wins; otherwise derived from the serial
    (dev unit -> "dev", production -> "stable"). For OTA routing use
    candidate_channels — a dev unit consumes BOTH tracks. Mirror of JS
    effectiveChannel.
    """
    if dev is not None and dev.channel:
        return dev.channel
    if dev is not None and serial_is_dev(dev.serial_number):
        return "dev"
    return "stable"


def candidate_channels(dev: "Device | None") -> list[str]:
    """Return the release tracks the OTA loop must consider for a device.

    Newest-wins across them. A dev unit (or a dev override) tracks the UNION
    of stable + dev so it never misses a stable build that is newer than the
    current dev tip (by SemVer, a final X.Y.Z is newer than X.Y.Z-dev.<ts>).
    A production unit, or an explicit stable override, tracks stable only.
    Mirror of JS candidateChannels.
    """
    override = dev.channel if dev is not None else ""
    if override == "stable":
        return ["stable"]
    if override == "dev" or (dev is not None and serial_is_dev(dev.serial_number)):
        return ["stable", "dev"]
    return ["stable"]


class RegistryError(Exception):
    pass


class NotFound(RegistryError):
    pass


@dataclass
class ProviderSet:
    """Legacy per-provider enable bool. Read for migration only — folded
    into ProviderModeSet on load and never written again. Mirror of the Go
    ProviderSet."""

    claude: bool = False
    codex: bool = False
    gemini: bool = False

    def to_dict(self) -> dict:
        return {"claude": self.claude, "codex": self.codex, "gemini": self.gemini}

    @classmethod
    def from_dict(cls, d: dict | None) -> "ProviderSet | None":
        if d is None:
            return None
        return cls(claude=bool(d.get("claude")), codex=bool(d.get("codex")), gemini=bool(d.get("gemini")))


# Per-provider mode that replaced the enable bool. "auto" trusts the
# broker's credential detection; "subscription" / "api_key" are device-side
# display overrides; "disabled" hides the provider. Mirror of Go.
PROVIDER_MODES = ("disabled", "auto", "subscription", "api_key")


def provider_mode_enabled(m: str | None) -> bool:
    return m is not None and m != "" and m != "disabled"


def valid_provider_mode(s: str) -> bool:
    return s in PROVIDER_MODES


def provider_mode_from_bool(b: bool) -> str:
    return "auto" if b else "disabled"


@dataclass
class ProviderModeSet:
    claude: str = "disabled"
    codex: str = "disabled"
    gemini: str = "disabled"

    def to_dict(self) -> dict:
        return {"claude": self.claude, "codex": self.codex, "gemini": self.gemini}

    @classmethod
    def from_dict(cls, d: dict | None) -> "ProviderModeSet | None":
        if d is None:
            return None
        return cls(claude=str(d.get("claude", "")), codex=str(d.get("codex", "")), gemini=str(d.get("gemini", "")))

    @classmethod
    def from_provider_set(cls, p: "ProviderSet | None") -> "ProviderModeSet | None":
        if p is None:
            return None
        return cls(
            claude=provider_mode_from_bool(p.claude),
            codex=provider_mode_from_bool(p.codex),
            gemini=provider_mode_from_bool(p.gemini),
        )


@dataclass
class ConfigPayload:
    version: int = 0
    broker_url: str = ""
    psk_hex: str = ""
    city: str = ""
    br_day: int | None = None
    br_night: int | None = None
    vol: int | None = None
    # providers is the legacy bool set — read for migration only, never
    # written (from_toml_dict folds it into provider_modes). provider_modes
    # is the live per-provider mode triple.
    providers: ProviderSet | None = None
    provider_modes: ProviderModeSet | None = None
    autorotate_enabled: bool | None = None
    autorotate_interval_s: int | None = None
    theme_mode: str = ""
    # Virtual pet — device-owned display settings, synced exactly like
    # theme_mode / brightness. pet_enabled: None = "no change" (default
    # true on-device). pet_species: enum 0..9 (cat..ghost); None = "no
    # change" / not picked yet, so no sentinel is stored. pet_name: up to
    # 15 chars; "" = use the species default name. See SETTINGS_REPORT.md.
    pet_enabled: bool | None = None
    # Custom-panel screen — device-owned display toggle, synced exactly
    # like pet_enabled. None = "no change"; defaults false on-device
    # (opt-in).
    panel_enabled: bool | None = None
    pet_species: int | None = None
    pet_name: str = ""
    # WiFi. wifi_ssid alone means "switch to a network the device already
    # remembers" — it holds the password, so asking the operator to retype it
    # is the friction tokenmonitor_set_wifi exists to remove. A password is
    # only needed for a network the device has never seen.
    #
    # wifi_pass is deliberately NOT carried into active on promote. Unlike
    # psk_hex, which the broker must keep to sign every later request, a WiFi
    # password has exactly one job — get onto the network once — after which
    # the device holds it in its own remembered-networks store. Keeping it
    # would mean the registry accumulated every network credential the fleet
    # was ever given, on disk, to no purpose.
    wifi_ssid: str = ""
    wifi_pass: str = ""
    # Per-device override of the Gemini model list surfaced as
    # /usage/gemini slots. None = "no opinion" (use global default);
    # empty list = "clear the override". Max 3 entries.
    gemini_models: list[str] | None = None
    # Diagnostic log upload toggle (NVS key tmon_log_en). None = "no
    # change"; dev units default on and factory units default off
    # on-device, so this is how an operator opts a production unit in.
    log_enabled: bool | None = None
    # OTA staging fields. The firmware's config_sync only arms the
    # on-device tmon_ota_* NVS keys when all three are present and
    # well-formed; empty strings mean "no firmware update" and travel
    # alongside any other config change.
    firmware_url: str = ""
    firmware_sha256: str = ""
    firmware_version: str = ""
    # Schema v2: signed manifest envelope. The firmware verifies the
    # Ed25519 signature over the canonical manifest BEFORE downloading
    # the .bin. Both fields travel inside the AES-CTR pending blob.
    firmware_manifest_b64: str = ""
    firmware_manifest_sig_b64: str = ""
    # Schema v2: anti-rollback floor mirrored from the device's
    # tmon_min_sv NVS key. Packed 8.8.16 = major.minor.patch.
    min_secure_version: int = 0

    def to_toml_dict(self) -> dict:
        d: dict = {"version": int(self.version)}
        if self.broker_url:
            d["broker_url"] = self.broker_url
        if self.psk_hex:
            d["psk_hex"] = self.psk_hex
        if self.city:
            d["city"] = self.city
        if self.br_day is not None:
            d["br_day"] = int(self.br_day)
        if self.br_night is not None:
            d["br_night"] = int(self.br_night)
        if self.vol is not None:
            d["vol"] = int(self.vol)
        # provider_modes is canonical; the legacy providers bool table is
        # never written (load migrates it).
        if self.provider_modes is not None:
            d["provider_modes"] = self.provider_modes.to_dict()
        if self.autorotate_enabled is not None:
            d["autorotate_enabled"] = bool(self.autorotate_enabled)
        if self.autorotate_interval_s is not None:
            d["autorotate_interval_s"] = int(self.autorotate_interval_s)
        if self.theme_mode:
            d["theme_mode"] = str(self.theme_mode)
        if self.pet_enabled is not None:
            d["pet_enabled"] = bool(self.pet_enabled)
        if self.panel_enabled is not None:
            d["panel_enabled"] = bool(self.panel_enabled)
        if self.pet_species is not None:
            d["pet_species"] = int(self.pet_species)
        if self.pet_name:
            d["pet_name"] = str(self.pet_name)
        if self.wifi_ssid:
            d["wifi_ssid"] = str(self.wifi_ssid)
        if self.wifi_pass:
            d["wifi_pass"] = str(self.wifi_pass)
        if self.gemini_models is not None and len(self.gemini_models) > 0:
            d["gemini_models"] = [str(m) for m in self.gemini_models]
        if self.log_enabled is not None:
            d["log_enabled"] = bool(self.log_enabled)
        if self.firmware_url:
            d["firmware_url"] = self.firmware_url
        if self.firmware_sha256:
            d["firmware_sha256"] = self.firmware_sha256
        if self.firmware_version:
            d["firmware_version"] = self.firmware_version
        if self.firmware_manifest_b64:
            d["firmware_manifest_b64"] = self.firmware_manifest_b64
        if self.firmware_manifest_sig_b64:
            d["firmware_manifest_sig_b64"] = self.firmware_manifest_sig_b64
        if self.min_secure_version:
            d["min_secure_version"] = int(self.min_secure_version)
        return d

    @classmethod
    def from_toml_dict(cls, d: dict | None) -> "ConfigPayload":
        d = d or {}
        return cls(
            version=int(d.get("version", 0)),
            broker_url=str(d.get("broker_url", "")),
            psk_hex=str(d.get("psk_hex", "")),
            city=str(d.get("city", "")),
            br_day=int(d["br_day"]) if "br_day" in d else None,
            br_night=int(d["br_night"]) if "br_night" in d else None,
            vol=int(d["vol"]) if "vol" in d else None,
            # Canonical field is provider_modes; fold any legacy providers
            # bool table into it and drop the bool so it is never re-emitted.
            providers=None,
            provider_modes=(
                ProviderModeSet.from_dict(d.get("provider_modes"))
                if d.get("provider_modes") is not None
                else ProviderModeSet.from_provider_set(ProviderSet.from_dict(d.get("providers")))
            ),
            autorotate_enabled=d["autorotate_enabled"] if "autorotate_enabled" in d else None,
            autorotate_interval_s=int(d["autorotate_interval_s"]) if "autorotate_interval_s" in d else None,
            theme_mode=str(d.get("theme_mode", "")),
            pet_enabled=bool(d["pet_enabled"]) if "pet_enabled" in d else None,
            panel_enabled=bool(d["panel_enabled"]) if "panel_enabled" in d else None,
            pet_species=int(d["pet_species"]) if "pet_species" in d else None,
            pet_name=str(d.get("pet_name", "")),
            wifi_ssid=str(d.get("wifi_ssid", "")),
            wifi_pass=str(d.get("wifi_pass", "")),
            gemini_models=[str(m) for m in d["gemini_models"]] if "gemini_models" in d else None,
            log_enabled=bool(d["log_enabled"]) if "log_enabled" in d else None,
            firmware_url=str(d.get("firmware_url", "")),
            firmware_sha256=str(d.get("firmware_sha256", "")),
            firmware_version=str(d.get("firmware_version", "")),
            firmware_manifest_b64=str(d.get("firmware_manifest_b64", "")),
            firmware_manifest_sig_b64=str(d.get("firmware_manifest_sig_b64", "")),
            min_secure_version=int(d.get("min_secure_version", 0)),
        )


def _iso_now() -> datetime:
    return datetime.now(tz=timezone.utc)


def local_ipv4_port(addr: str) -> str:
    """Normalise a socket-local address to "<ipv4>:<port>", else "".

    An IPv4-mapped address ("::ffff:192.168.1.28", what a dual-stack listener
    reports) is unwrapped so a broker bound to "::" records the same string as
    one bound to "0.0.0.0" — the device compares this origin by exact string
    match, so the two must not disagree. Loopback and the unspecified address
    return "": both are real local addresses, but neither is what a device on
    the LAN dialled, and recording one would hand out a firmware_url pointing
    back at the device itself.
    """
    if not addr:
        return ""
    host = addr
    port = ""
    if host.startswith("["):
        host, _, rest = host[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif host.count(":") == 1:
        host, _, port = host.partition(":")
    else:
        return ""
    if not port or not port.isdigit():
        return ""
    if host.lower().startswith("::ffff:"):
        host = host[7:]
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        return ""
    if ip.is_loopback or ip.is_unspecified:
        return ""
    return f"{ip}:{port}"


def remote_ipv4(remote_addr: str) -> str:
    """The IPv4 literal in an "ip", "ip:port" or "[v6]:port" peer, else "".

    An IPv4-mapped address ("::ffff:192.168.1.5", what a dual-stack listener
    reports) is unwrapped. Loopback returns "" — a request from this host is
    not a device on the LAN, and recording it would replace the address a
    later OTA wants to match its own interfaces against.
    """
    if not remote_addr:
        return ""
    host = remote_addr
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    if host.lower().startswith("::ffff:"):
        host = host[7:]
    try:
        addr = ipaddress.IPv4Address(host)
    except ValueError:
        return ""
    return "" if addr.is_loopback else str(addr)


@dataclass
class Active:
    payload: ConfigPayload = field(default_factory=ConfigPayload)
    last_seen: datetime | None = None
    # The source address the device was last seen from, observed state exactly
    # like last_seen. It exists so the broker can answer "which of MY addresses
    # is on the device's network" when staging an OTA: a host with WiFi and
    # Ethernet on different subnets would otherwise hand out a firmware_url the
    # device cannot reach, and — worse — one the firmware treats as a foreign
    # origin, so it withholds the HMAC headers and the download 401s.
    # Best-effort and never a security input: it only ranks addresses we own.
    last_ip: str = ""
    # OUR side of that same connection — the "<ipv4>:<port>" socket-local
    # address the device actually dialled on its last authenticated request,
    # taken from the socket and never from the Host header (which a relay
    # forwards untouched).
    #
    # It is the only address known to match the device's NVS svc_url, and the
    # firmware compares OTA origins against that by exact strcmp: hand it a
    # firmware_url on any other address of ours and it withholds the HMAC
    # headers, so /firmware/ 401s and — unlike the manifest gate — the version
    # gets poisoned on-device after three tries. Observed state, best-effort,
    # never a security input: it only ever selects among addresses we own.
    last_local_addr: str = ""
    # Device-OBSERVED state, not configuration: the networks the device
    # remembers, by NAME only. It lives here beside last_seen rather than in
    # ConfigPayload because nothing may ever push it TO a device — it is only
    # reported back FROM one, and putting it in the payload would make it look
    # settable. Each entry: {"ssid": str, "verified": bool, "open": bool}.
    # None means the device never reported (firmware predating the field).
    wifi_known: list[dict] | None = None


@dataclass
class Pending:
    payload: ConfigPayload = field(default_factory=ConfigPayload)
    created_at: datetime = field(default_factory=_iso_now)


@dataclass
class Device:
    device_id: str
    # Schema v2 — factory identity reported by the device via
    # X-Tmon-Serial / X-Tmon-Sku headers on /sync. Empty until the device
    # is seen with a v2 firmware. NEVER authoritative — the eFuse
    # wins.
    serial_number: str = ""
    hw_sku: str = ""
    # Schema v3 — OTA release track. "" / "stable" both mean the stable
    # track (the key is OMITTED on disk in that case); "dev" means the
    # rolling dev tag. Device-level (a sibling of hw_sku), NOT part of the
    # config payload. Always stored canonical via normalize_channel.
    channel: str = ""
    # Per-device OTA revert tombstone: a firmware version the AUTO-discovery
    # loop (ota.decide) must NOT re-stage. tokenmonitor_revert writes the
    # version the device is being reverted FROM here, so a canary the device
    # rolled back is not immediately re-announced (the device reports the old
    # version, active=old, decide() sees published > active and would otherwise
    # re-stage the exact bad release). Only the auto path honours it — manual
    # set_device_pending / publish targeted at the device still override.
    # Cleared on /sync once the device reports a version STRICTLY NEWER than the
    # tombstone. Device-level (sibling of channel), NOT in the config payload.
    # Mirror of go/js blocked_firmware_version.
    blocked_firmware_version: str = ""
    # An operator-staged broker_url that was removed from the pending without
    # ever being sent, because the device turned out to run firmware that
    # resolves the broker by mDNS (see BROKER_URL_PUSHED_BELOW_FW). Kept so
    # list_devices can say what happened to the re-point instead of letting it
    # vanish; cleared by the next staged broker_url or a re-provision.
    # Device-level, never on the wire. Mirror of Go BrokerURLDropped.
    broker_url_dropped: str = ""
    active: Active = field(default_factory=Active)
    pending: Pending | None = None

    def to_toml(self) -> str:
        doc: dict = {
            "schema_version": SCHEMA_VERSION,
            "device_id": self.device_id,
        }
        if self.serial_number:
            doc["serial_number"] = self.serial_number
        if self.hw_sku:
            doc["hw_sku"] = self.hw_sku
        if self.channel:
            doc["channel"] = self.channel
        if self.blocked_firmware_version:
            doc["blocked_firmware_version"] = self.blocked_firmware_version
        if self.broker_url_dropped:
            doc["broker_url_dropped"] = self.broker_url_dropped
        doc["active"] = self.active.payload.to_toml_dict()
        if self.active.last_seen:
            doc["active"]["last_seen"] = self.active.last_seen
        if self.active.last_ip:
            doc["active"]["last_ip"] = self.active.last_ip
        if self.active.last_local_addr:
            doc["active"]["last_local_addr"] = self.active.last_local_addr
        # "is not None", not truthiness: an empty list means the device
        # reported remembering NO networks, which is a different answer from
        # never having reported at all — and every load() re-reads this file,
        # so collapsing them here would make the empty case unreachable.
        if self.active.wifi_known is not None:
            doc["active"]["wifi_known"] = [
                {"ssid": str(n.get("ssid", "")),
                 "verified": bool(n.get("verified")),
                 "open": bool(n.get("open"))}
                for n in self.active.wifi_known
            ]
        if self.pending is not None:
            p = self.pending.payload.to_toml_dict()
            p["created_at"] = self.pending.created_at
            doc["pending"] = p
        return tomli_w.dumps(doc)


def _device_from_toml(text: str) -> Device:
    d = tomllib.loads(text)
    schema = int(d.get("schema_version", 0))
    # v0 = freshly-decoded zero value. v1 is the pre-serial schema, v2 is
    # pre-channel — all migrated transparently: serial / sku / channel
    # stay empty/default until populated. Next save bumps to SCHEMA_VERSION.
    if schema not in (0, 1, 2, SCHEMA_VERSION):
        raise RegistryError(f"registry: schema {schema}, expected {SCHEMA_VERSION}")
    device_id = str(d.get("device_id", ""))
    active_d = d.get("active") or {}
    active = Active(payload=ConfigPayload.from_toml_dict(active_d))
    if "last_seen" in active_d:
        ls = active_d["last_seen"]
        active.last_seen = ls if isinstance(ls, datetime) else _parse_iso(str(ls))
    active.last_ip = str(active_d.get("last_ip", ""))
    active.last_local_addr = str(active_d.get("last_local_addr", ""))
    if "wifi_known" in active_d:
        active.wifi_known = [
            {"ssid": str(n.get("ssid", "")),
             "verified": bool(n.get("verified")),
             "open": bool(n.get("open"))}
            for n in (active_d.get("wifi_known") or [])
        ]
    pending = None
    if "pending" in d:
        p_d = d["pending"]
        pending = Pending(
            payload=ConfigPayload.from_toml_dict(p_d),
            created_at=(p_d["created_at"] if isinstance(p_d.get("created_at"), datetime) else _parse_iso(str(p_d.get("created_at", "")))),
        )
    return Device(
        device_id=device_id,
        serial_number=str(d.get("serial_number", "")),
        hw_sku=str(d.get("hw_sku", "")),
        channel=normalize_channel(d.get("channel")),
        blocked_firmware_version=str(d.get("blocked_firmware_version", "")),
        broker_url_dropped=str(d.get("broker_url_dropped", "")),
        active=active,
        pending=pending,
    )


def _parse_iso(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


class Registry:
    """Per-device TOML store. Locking via flock on sibling .lock file."""

    def __init__(self, devices_dir: str) -> None:
        if not devices_dir:
            raise ValueError("registry: empty directory")
        self._dir = Path(devices_dir)
        self._dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._proc_lock = threading.Lock()

    @property
    def dir(self) -> str:
        return str(self._dir)

    def _path(self, device_id: str) -> Path:
        return self._dir / f"{device_id}.toml"

    class _FileLock:
        def __init__(self, path: Path) -> None:
            self._path = path
            self._fd: int | None = None

        def __enter__(self) -> "Registry._FileLock":
            # 0o600, matching Go and JS: the lock file is empty, but it sits
            # beside the PSK-bearing TOMLs and the whole store is owner-only.
            self._fd = os.open(str(self._path), os.O_CREAT | os.O_RDWR, 0o600)
            fcntl.flock(self._fd, fcntl.LOCK_EX)
            return self

        def __exit__(self, *_exc) -> None:
            if self._fd is not None:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
                os.close(self._fd)
                self._fd = None

    def _with_lock(self, device_id: str):
        lock_path = self._dir / f"{device_id}.toml.lock"
        return self._FileLock(lock_path)

    def load(self, device_id: str) -> Device:
        if not valid_device_id(device_id):
            raise RegistryError(f"registry: invalid device_id {device_id!r}")
        # This runs before authentication (it is how the PSK is found), so an
        # unknown id is turned away before the lock file is created: otherwise
        # anyone on the LAN could fill the store with one file per invented id.
        if not self._path(device_id).exists():
            raise NotFound(f"registry: device {device_id} not found")
        with self._with_lock(device_id):
            return self._load_locked(device_id)

    def _load_locked(self, device_id: str) -> Device:
        path = self._path(device_id)
        try:
            text = path.read_text()
        except FileNotFoundError as e:
            raise NotFound(f"registry: device {device_id} not found") from e
        return _device_from_toml(text)

    def _save_locked(self, dev: Device) -> None:
        if not valid_device_id(dev.device_id):
            raise RegistryError(f"registry: invalid device_id {dev.device_id!r}")
        path = self._path(dev.device_id)
        # Read back what is about to replace the record: one that no longer
        # loads takes the device's PSK with it. The encode rejects surrogates,
        # which is how an undecodable header byte arrives.
        try:
            text = dev.to_toml()
            data = text.encode("utf-8")
            _device_from_toml(text)
        except Exception as e:
            raise RegistryError(f"registry: refusing to save an unreadable {path}: {e}") from e
        tmp = path.with_suffix(path.suffix + ".tmp")
        # 0o600: device PSKs live here in plaintext. See compat/SECURITY.md.
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)

    def register(self, device_id: str, active: ConfigPayload, channel: str = "") -> Device:
        if not valid_device_id(device_id):
            raise RegistryError(f"registry: invalid device_id {device_id!r}")
        # The PSK is the whole of an enrolment. broker_url is optional: the
        # device resolves its broker by mDNS, so the record only keeps a
        # last-known one.
        if not active.psk_hex:
            raise RegistryError("registry: register requires psk_hex")
        if len(active.psk_hex) != 64 or not re.fullmatch(r"[0-9a-fA-F]{64}", active.psk_hex):
            raise RegistryError("registry: psk_hex must be 64 lowercase hex chars")
        active.psk_hex = active.psk_hex.lower()
        active.version = 1
        # Release channel is a device-level attribute, NOT part of the
        # config payload. Mirror of JS register() pulling `channel` off
        # the incoming payload.
        ch = normalize_channel(channel)
        with self._with_lock(device_id):
            try:
                self._load_locked(device_id)
                raise RegistryError(f"registry: device {device_id} already exists")
            except NotFound:
                pass
            dev = Device(device_id=device_id, channel=ch, active=Active(payload=active))
            self._save_locked(dev)
            return dev

    def replace_active(
        self, device_id: str, active: ConfigPayload, channel: str | None = None
    ) -> Device:
        """Overwrite a device's active config in place, preserving ALL
        device-level metadata (serial, hw_sku, channel, OTA tombstones, …) and
        clearing any pending. The version is carried forward, never reset: the
        highest number this record ever used (active, or a pending that may
        have been handed out). A re-provisioned device that kept its NVS still
        reports its old config version and may still hold a candidate; a record
        restarted at 1 would stage its next pending under a number the device
        already knows.

        For a physical RE-PROVISION (user re-ran /tokenmonitor:configure after
        wiping NVS): the device has already applied the new broker_url+psk and
        proved presence with the pairing code, so converge the active record
        rather than queue a pending the wiped device can neither decrypt (sealed
        with the old psk) nor promote (it reports config version 0). Mirror of Go
        ReplaceActive. See #8. Device must already exist (NotFound bubbles up)."""
        if not valid_device_id(device_id):
            raise RegistryError(f"registry: invalid device_id {device_id!r}")
        if not active.psk_hex:
            raise RegistryError("registry: replace requires psk_hex")
        if len(active.psk_hex) != 64 or not re.fullmatch(r"[0-9a-fA-F]{64}", active.psk_hex):
            raise RegistryError("registry: psk_hex must be 64 lowercase hex chars")
        active.psk_hex = active.psk_hex.lower()
        with self._with_lock(device_id):
            dev = self._load_locked(device_id)
            active.version = dev.active.payload.version
            if dev.pending is not None and dev.pending.payload.version > active.version:
                active.version = dev.pending.payload.version
            if active.version == 0:
                active.version = 1
            # Carry over device-reported OTA state from the existing active
            # record: firmware_version (the running image the device last
            # reported) and min_secure_version (the anti-rollback floor). The
            # provisioning payload leaves these zero, so a wholesale replace
            # would reset the floor to 0 and weaken anti-rollback until the
            # device next reports. last_seen is device-observation state too, so
            # keep it rather than reset freshness.
            prev = dev.active
            active.firmware_version = prev.payload.firmware_version
            active.min_secure_version = prev.payload.min_secure_version
            dev.active = Active(payload=active, last_seen=prev.last_seen,
                                last_ip=prev.last_ip,
                                last_local_addr=prev.last_local_addr,
                                wifi_known=prev.wifi_known)
            dev.pending = None
            dev.broker_url_dropped = ""
            if channel is not None:
                dev.channel = normalize_channel(channel)
            self._save_locked(dev)
            return dev

    def drop_pending_broker_url(self, device_id: str, observed_version: int) -> str:
        """Remove an operator-staged broker_url from the pending (one that
        differs from the active record's) and remember it in
        broker_url_dropped. The /sync handler calls it when the device asking
        turns out not to be legacy firmware: the address would never be sent,
        and leaving it queued would promote it into the active record as if the
        device had taken it.

        The pending survives with its version bumped, even when the address was
        all it held. The bump is what retires a candidate the device may
        already have stored from the version that carried the address — the
        firmware's probe compares only the version number, so reusing it (now,
        or for the next staging) would let that stale candidate be promoted,
        address included.

        observed_version is the config version the device reports. When it
        equals the pending's, the device already applied this pending —
        address included, back when it was still legacy — and upgraded before
        acknowledging it; nothing is dropped, so the acknowledgement promotes
        it as usual (dropping would also strand a PSK rotation the device has
        already taken). Returns the dropped URL, "" when there was none.
        Mirror of Go DropPendingBrokerURL."""
        if not valid_device_id(device_id):
            raise RegistryError(f"registry: invalid device_id {device_id!r}")
        with self._with_lock(device_id):
            dev = self._load_locked(device_id)
            act = dev.active.payload
            if dev.pending is None or not dev.pending.payload.broker_url:
                return ""
            if dev.pending.payload.broker_url == act.broker_url:
                return ""
            if dev.pending.payload.version == observed_version:
                return ""
            dropped = dev.pending.payload.broker_url
            dev.broker_url_dropped = dropped
            dev.pending.payload.broker_url = act.broker_url
            dev.pending.payload.version += 1
            self._save_locked(dev)
            return dropped

    def set_pending(self, device_id: str, update: ConfigPayload) -> Device:
        if not valid_device_id(device_id):
            raise RegistryError(f"registry: invalid device_id {device_id!r}")
        if update.psk_hex:
            if len(update.psk_hex) != 64 or not re.fullmatch(r"[0-9a-fA-F]{64}", update.psk_hex):
                raise RegistryError("registry: psk_hex must be 64 lowercase hex chars")
            update.psk_hex = update.psk_hex.lower()
        with self._with_lock(device_id):
            dev = self._load_locked(device_id)
            base = dev.pending.payload if dev.pending else dev.active.payload
            merged = _merge_payload(base, update)
            if update.broker_url:
                dev.broker_url_dropped = ""  # a new re-point supersedes the old report
            next_version = dev.active.payload.version + 1
            if dev.pending and dev.pending.payload.version >= next_version:
                next_version = dev.pending.payload.version + 1
            merged.version = next_version
            # A queued pending is never withdrawn: undoing it leaves a pending
            # that equals active, under a new version, delivered and promoted
            # like any other. Withdrawing it would let the next staging reuse
            # the same number (active.version+1) for different content — and
            # the firmware's candidate probe compares only the number, as does
            # the AES-GCM AAD. Versions only move forward (Go SetPending).
            # Asking for the recorded network is a real change when the device
            # says it last used another (its list is most-recent first).
            known = dev.active.wifi_known or []
            moved_off = bool(update.wifi_ssid and known and known[0]["ssid"] != update.wifi_ssid)
            if (dev.pending is None and not moved_off
                    and _payload_equivalent(merged, dev.active.payload)):
                pass  # nothing queued, nothing to change: no version handed out
            else:
                # The active record's WiFi network is not carried into a new
                # pending: the device was already sent there, and may have been
                # moved since from its own screen. One still waiting in an
                # unapplied pending is kept. After the comparison above, never
                # before: without its SSID an unchanged payload would stage a
                # version that changes nothing.
                if dev.pending is None and not update.wifi_ssid:
                    merged.wifi_ssid = merged.wifi_pass = ""
                dev.pending = Pending(payload=merged, created_at=_iso_now())
            self._save_locked(dev)
            return dev

    def report_settings(
        self,
        device_id: str,
        *,
        theme_mode: str | None = None,
        br_day: int | None = None,
        br_night: int | None = None,
        vol: int | None = None,
        autorotate_enabled: bool | None = None,
        autorotate_interval_s: int | None = None,
        pet_enabled: bool | None = None,
        panel_enabled: bool | None = None,
        pet_species: int | None = None,
        pet_name: str | None = None,
        wifi_known: list[dict] | None = None,
    ) -> Device:
        """Apply device-reported display settings to the stored config WITHOUT
        bumping the version. The device owns these fields (the user sets them on
        the screen), so the broker mirrors them into Active — and into a queued
        Pending, if any, so an in-flight OTA/config change does not re-introduce
        the stale value on promotion. See compat/SETTINGS_REPORT.md."""
        if not valid_device_id(device_id):
            raise RegistryError(f"registry: invalid device_id {device_id!r}")
        with self._with_lock(device_id):
            dev = self._load_locked(device_id)
            changed = _apply_reported(
                dev.active.payload, theme_mode, br_day, br_night, vol,
                autorotate_enabled, autorotate_interval_s,
                pet_enabled, panel_enabled, pet_species, pet_name,
            )
            # Observed state, replaced wholesale rather than merged: the
            # device is the only authority on what it remembers, and a network
            # it has forgotten must disappear here too, or set_wifi would keep
            # offering a password-free switch to something no longer stored. A
            # None report (firmware too old to send the list) leaves the last
            # known one alone instead of erasing it.
            if wifi_known is not None and dev.active.wifi_known != wifi_known:
                dev.active.wifi_known = wifi_known
                changed = True
            if dev.pending is not None:
                changed = _apply_reported(
                    dev.pending.payload, theme_mode, br_day, br_night, vol,
                    autorotate_enabled, autorotate_interval_s,
                    pet_enabled, panel_enabled, pet_species, pet_name,
                ) or changed
            if changed:
                self._save_locked(dev)
            return dev

    def maybe_promote(self, device_id: str, observed_version: int, used_pending_psk: bool) -> bool:
        if not valid_device_id(device_id):
            raise RegistryError(f"registry: invalid device_id {device_id!r}")
        with self._with_lock(device_id):
            try:
                dev = self._load_locked(device_id)
            except NotFound:
                return False
            if dev.pending is None or observed_version != dev.pending.payload.version:
                return False
            # Allow promotion without a pending-PSK signature only when
            # the rotation does not actually change the PSK. Otherwise
            # theme-only / city-only / brightness-only pending updates
            # would never clear from the registry.
            if not used_pending_psk and dev.pending.payload.psk_hex != dev.active.payload.psk_hex:
                return False
            promoted_payload = dev.pending.payload
            # The device has applied this payload, so the WiFi password has
            # done its one job and now lives in the device's own store.
            # Dropping it here is what keeps the registry from accumulating
            # every network credential the fleet was ever handed. The SSID
            # stays: it is not a secret, and it is genuinely useful to see
            # which network a device is meant to be on.
            promoted_payload.wifi_pass = ""
            # A pending that did not move the device says nothing about its
            # network, so the last one it was sent to stands.
            if not promoted_payload.wifi_ssid:
                promoted_payload.wifi_ssid = dev.active.payload.wifi_ssid
            dev.active = Active(
                payload=promoted_payload,
                last_seen=_iso_now(),
                last_ip=dev.active.last_ip,
                last_local_addr=dev.active.last_local_addr,
                # Observed state survives a config promote untouched — the
                # device reports it on its own cadence and a promote knows
                # nothing about it. Without this the list would be wiped on
                # every promote and set_wifi would fall back to asking for a
                # password it already has.
                wifi_known=dev.active.wifi_known,
            )
            dev.pending = None
            self._save_locked(dev)
            return True

    def touch(self, device_id: str, remote_addr: str = "",
              local_addr: str = "") -> None:
        """Record freshness (and both ends of the connection) after a verified
        request.

        remote_addr is the request's peer, "host:port" or a bare host; anything
        that is not a usable IPv4 literal leaves the recorded address alone
        rather than clearing it, so a request arriving over IPv6 or loopback
        does not erase the LAN address a later OTA wants to match against.

        local_addr is our own side, "<ipv4>:<port>" — what the device dialled.
        Same rule: a value we cannot read leaves the last good one in place,
        because a stale broker origin still beats guessing among this host's
        interfaces.
        """
        if not valid_device_id(device_id):
            return
        ip = remote_ipv4(remote_addr)
        local = local_ipv4_port(local_addr)
        with self._with_lock(device_id):
            try:
                dev = self._load_locked(device_id)
            except NotFound:
                return
            dev.active.last_seen = _iso_now()
            if ip:
                dev.active.last_ip = ip
            if local:
                dev.active.last_local_addr = local
            self._save_locked(dev)

    def set_serial(self, device_id: str, serial: str, sku: str) -> None:
        """Persist X-Tmon-Serial / X-Tmon-Sku reported by the device.

        Non-destructive: empty strings preserve existing values so a v2
        broker rendezvousing with a v1 firmware doesn't lose the
        serial it already knew. Unknown devices are silently ignored
        (the headers arrived alongside an authenticated request).
        """
        if not valid_device_id(device_id):
            return
        with self._with_lock(device_id):
            try:
                dev = self._load_locked(device_id)
            except NotFound:
                return
            changed = False
            if serial and serial != dev.serial_number:
                dev.serial_number = serial
                changed = True
            if sku and sku != dev.hw_sku:
                dev.hw_sku = sku
                changed = True
            if changed:
                self._save_locked(dev)

    def set_active_firmware_version(self, device_id: str, fw_version: str) -> None:
        """Persist the firmware version the device reports running
        (X-Tmon-Fw-Version) into Active.payload.firmware_version.

        This is what ota.decide() keys off ("from"), so persisting it fixes
        auto-discovery re-staging the same release after a canary revert (the
        in-memory-only path forgot the running version on restart). Empty
        values are ignored; the file is re-written only on an actual change
        (bounded churn under a 60s poll). Unknown devices are ignored.
        """
        if not valid_device_id(device_id):
            return
        if not fw_version:
            return
        from ..ota import compare_semver  # lazy: avoid import cycle (ota → registry)

        with self._with_lock(device_id):
            try:
                dev = self._load_locked(device_id)
            except NotFound:
                return
            # Clear a stale revert tombstone once the device has moved on to a
            # version STRICTLY NEWER than the blocked one (a fixed release
            # landed). Guarded by compare_semver so unparseable reports never
            # touch it — and, unlike pack_semver, so that two builds sharing a
            # base still order: pack_semver drops the "-dev.<ts>" prerelease, so
            # 0.10.0-dev.<later> would pack EQUAL to a blocked
            # 0.10.0-dev.<earlier> and never clear it. Computed independently of
            # the only-on-change guard so a clear still persists even if the
            # running version is unchanged.
            clear_blocked = False
            if dev.blocked_firmware_version:
                cmp = compare_semver(fw_version, dev.blocked_firmware_version)
                if cmp is not None and cmp > 0:
                    clear_blocked = True
            if dev.active.payload.firmware_version == fw_version and not clear_blocked:
                return
            dev.active.payload.firmware_version = fw_version
            if clear_blocked:
                dev.blocked_firmware_version = ""
            self._save_locked(dev)

    def set_blocked_firmware_version(self, device_id: str, version: str) -> None:
        """Record (or clear, when version is "") the per-device OTA revert
        tombstone — a firmware version the auto-discovery loop must not
        re-stage. Written by tokenmonitor_revert with the version the device is
        being reverted FROM. Only-on-change; unknown devices ignored. Mirror of
        go/js stores.
        """
        if not valid_device_id(device_id):
            return
        with self._with_lock(device_id):
            try:
                dev = self._load_locked(device_id)
            except NotFound:
                return
            if dev.blocked_firmware_version != version:
                dev.blocked_firmware_version = version
                self._save_locked(dev)

    def set_channel(self, device_id: str, channel: str) -> None:
        """Persist the device's OTA release track ("" / "stable" vs "dev").

        Device-level (like set_serial), applied immediately — it only
        steers which GitHub asset the OTA loop fetches; the firmware
        never sees it. The value is canonicalised via normalize_channel;
        the file is re-written only when the channel actually changes.
        Unknown devices are silently ignored. Mirror of JS setChannel.
        """
        if not valid_device_id(device_id):
            return
        norm = normalize_channel(channel)
        with self._with_lock(device_id):
            try:
                dev = self._load_locked(device_id)
            except NotFound:
                return
            if norm != dev.channel:
                dev.channel = norm
                self._save_locked(dev)

    def record_min_sv(self, device_id: str, sv: int) -> None:
        """Mirror the anti-rollback floor the device reports in X-Tmon-Min-Sv.
        It FOLLOWS the device, including downwards.

        It used to be monotonic here, on the reasoning that a spoofed-high value
        could only lock a device out of downgrades. That stopped being true once
        the broker began refusing to stage a manifest whose floor sits below the
        device's (gate.predict_device_gate): a mirror that is stale-high now
        blocks legitimate updates too, and the operator sees a refusal citing a
        floor the device does not actually have.

        Following the device is safe. tmon_min_sv is the device's own state and
        the device enforces it regardless of what it told us; the header is
        unsigned metadata by contract (compat/SECURITY.md), so a lie here cannot
        make the device install anything it would otherwise refuse — it can only
        make the broker offer something the device then rejects, which is the
        pre-existing behaviour for every unsigned header. Monotonicity is still
        enforced where it belongs: _merge_payload refuses to LOWER the floor via
        a pushed config. Mirror of Go RecordMinSV / JS recordMinSV.
        """
        if not valid_device_id(device_id):
            return
        with self._with_lock(device_id):
            try:
                dev = self._load_locked(device_id)
            except NotFound:
                return
            if sv == dev.active.payload.min_secure_version:
                return
            dev.active.payload.min_secure_version = int(sv)
            self._save_locked(dev)

    def psks_for(self, device_id: str) -> tuple[bytes | None, bytes | None]:
        dev = self.load(device_id)
        active = bytes.fromhex(dev.active.payload.psk_hex) if dev.active.payload.psk_hex else None
        pending = None
        if (
            dev.pending is not None
            and dev.pending.payload.psk_hex
            and dev.pending.payload.psk_hex != dev.active.payload.psk_hex
        ):
            pending = bytes.fromhex(dev.pending.payload.psk_hex)
        return active, pending

    def list_device_ids(self) -> list[str]:
        """Return device_id slugs found on disk, sorted ascending.

        Cheaper than ``list`` for callers that only need IDs (e.g. the
        mDNS advertiser populating the TXT ``devs=`` record). Parse
        failures on individual files don't abort the scan.
        """
        out: list[str] = []
        for entry in sorted(self._dir.iterdir()):
            name = entry.name
            if not entry.is_file() or not name.endswith(".toml"):
                continue
            device_id = name[:-5]
            if not valid_device_id(device_id):
                continue
            out.append(device_id)
        return out

    def list(self) -> list[Device]:
        out: list[Device] = []
        for entry in sorted(self._dir.iterdir()):
            name = entry.name
            if not entry.is_file() or not name.endswith(".toml"):
                continue
            device_id = name[:-5]
            if not valid_device_id(device_id):
                continue
            try:
                out.append(self.load(device_id))
            except Exception:
                continue
        return out


def _apply_reported(
    p: ConfigPayload,
    theme_mode: str | None,
    br_day: int | None,
    br_night: int | None,
    vol: int | None,
    autorotate_enabled: bool | None,
    autorotate_interval_s: int | None,
    pet_enabled: bool | None = None,
    panel_enabled: bool | None = None,
    pet_species: int | None = None,
    pet_name: str | None = None,
) -> bool:
    """Overlay reported device-owned fields onto a payload, clamping numeric
    ranges and ignoring an unknown theme_mode. Returns True if anything changed.
    Operator-owned fields are never touched."""
    changed = False

    def _clamp(v: int, lo: int, hi: int) -> int:
        return lo if v < lo else hi if v > hi else v

    if theme_mode in ("day", "night", "auto"):
        if p.theme_mode != theme_mode:
            p.theme_mode = theme_mode
            changed = True
    if br_day is not None:
        v = _clamp(int(br_day), 10, 100)
        if p.br_day != v:
            p.br_day = v
            changed = True
    if br_night is not None:
        v = _clamp(int(br_night), 5, 100)
        if p.br_night != v:
            p.br_night = v
            changed = True
    if vol is not None:
        v = _clamp(int(vol), 0, 100)
        if p.vol != v:
            p.vol = v
            changed = True
    if autorotate_enabled is not None:
        b = bool(autorotate_enabled)
        if p.autorotate_enabled != b:
            p.autorotate_enabled = b
            changed = True
    if autorotate_interval_s is not None:
        v = _clamp(int(autorotate_interval_s), 1, 300)
        if p.autorotate_interval_s != v:
            p.autorotate_interval_s = v
            changed = True
    if pet_enabled is not None:
        b = bool(pet_enabled)
        if p.pet_enabled != b:
            p.pet_enabled = b
            changed = True
    if panel_enabled is not None:
        b = bool(panel_enabled)
        if p.panel_enabled != b:
            p.panel_enabled = b
            changed = True
    if pet_species is not None:
        # Clamp to the species enum 0..9 like every other numeric. Absence
        # (None) is handled by the caller — the device omits the field until
        # it has picked a species, so no sentinel is stored.
        v = _clamp(int(pet_species), 0, 9)
        if p.pet_species != v:
            p.pet_species = v
            changed = True
    if pet_name is not None:
        name = str(pet_name)[:15]
        if p.pet_name != name:
            p.pet_name = name
            changed = True
    return changed


# The firmware release where the broker's address stopped being configuration:
# from 1.0.1 the device resolves it by mDNS and adopts it on a response
# signature, so a broker_url in a /sync pending is sent only to firmware
# reporting a version BELOW this. See compat/README.md, "Legacy firmware
# compatibility".
BROKER_URL_PUSHED_BELOW_FW = "1.0.1"


def broker_url_fw(fw: str) -> tuple[bool, bool]:
    """Classify a device's reported firmware version for the one legacy field
    the control plane still pushes: broker_url. Returns (legacy, known): known
    is False for an empty or unparseable version; legacy is True only for a
    parseable version below BROKER_URL_PUSHED_BELOW_FW.

    The comparison is on the numeric MAJOR.MINOR.PATCH base, any "-dev.<ts>"
    suffix ignored: the version was bumped to 1.0.1 in the same commit that
    made the address mDNS-resolved (31cfd43), so every 1.0.1-dev.* build
    already has it and every 1.0.0-dev.* build does not."""
    from ..ota import pack_semver  # lazy: avoid import cycle (ota → registry)

    got = pack_semver((fw or "").strip())
    if got is None:
        return False, False
    floor = pack_semver(BROKER_URL_PUSHED_BELOW_FW)
    assert floor is not None  # constant is well-formed
    return got < floor, True


def _merge_payload(base: ConfigPayload, upd: ConfigPayload) -> ConfigPayload:
    out = ConfigPayload(
        version=base.version,
        broker_url=upd.broker_url or base.broker_url,
        psk_hex=upd.psk_hex or base.psk_hex,
        city=upd.city or base.city,
        br_day=upd.br_day if upd.br_day is not None and upd.br_day != 0 else base.br_day,
        br_night=upd.br_night if upd.br_night is not None and upd.br_night != 0 else base.br_night,
        vol=upd.vol if upd.vol is not None else base.vol,
        providers=None,
        provider_modes=(
            upd.provider_modes
            if upd.provider_modes is not None
            else (ProviderModeSet.from_provider_set(upd.providers) if upd.providers is not None else base.provider_modes)
        ),
        autorotate_enabled=upd.autorotate_enabled if upd.autorotate_enabled is not None else base.autorotate_enabled,
        autorotate_interval_s=upd.autorotate_interval_s if upd.autorotate_interval_s is not None else base.autorotate_interval_s,
        theme_mode=upd.theme_mode or base.theme_mode,
        pet_enabled=upd.pet_enabled if upd.pet_enabled is not None else base.pet_enabled,
        panel_enabled=upd.panel_enabled if upd.panel_enabled is not None else base.panel_enabled,
        pet_species=upd.pet_species if upd.pet_species is not None else base.pet_species,
        pet_name=upd.pet_name or base.pet_name,
        # WiFi moves as a PAIR, always. A password belongs to one SSID, so a
        # new SSID takes the update's password even when that is empty
        # ("switch to a network you already remember") — carrying the previous
        # SSID's password forward would ship the wrong credential for the new
        # network. Keyed on the SSID: a bare password has nothing to apply to.
        wifi_ssid=upd.wifi_ssid or base.wifi_ssid,
        wifi_pass=upd.wifi_pass if upd.wifi_ssid else base.wifi_pass,
        gemini_models=list(upd.gemini_models) if upd.gemini_models is not None else base.gemini_models,
        log_enabled=upd.log_enabled if upd.log_enabled is not None else base.log_enabled,
        firmware_url=upd.firmware_url or base.firmware_url,
        firmware_sha256=upd.firmware_sha256 or base.firmware_sha256,
        firmware_version=upd.firmware_version or base.firmware_version,
        firmware_manifest_b64=upd.firmware_manifest_b64 or base.firmware_manifest_b64,
        firmware_manifest_sig_b64=upd.firmware_manifest_sig_b64 or base.firmware_manifest_sig_b64,
        # min_secure_version is monotonic — never lowers.
        min_secure_version=max(upd.min_secure_version, base.min_secure_version),
    )
    return out


def _payload_equivalent(a: ConfigPayload, b: ConfigPayload) -> bool:
    # wifi_pass is compared even though a promoted active always has it
    # empty. That asymmetry is the point: re-staging the SSID the device is
    # already on, WITH a password, is how an operator fixes a network whose
    # password changed. Comparing the SSID alone would call that a no-op and
    # silently drop the fix.
    if (
        a.broker_url != b.broker_url
        or a.psk_hex != b.psk_hex
        or a.wifi_ssid != b.wifi_ssid
        or a.wifi_pass != b.wifi_pass
        or a.city != b.city
        or a.br_day != b.br_day
        or a.br_night != b.br_night
        or a.vol != b.vol
    ):
        return False
    if (a.provider_modes is None) != (b.provider_modes is None):
        return False
    if a.provider_modes is not None and (
        a.provider_modes.claude != b.provider_modes.claude
        or a.provider_modes.codex != b.provider_modes.codex
        or a.provider_modes.gemini != b.provider_modes.gemini
    ):
        return False
    if (a.autorotate_enabled is None) != (b.autorotate_enabled is None):
        return False
    if a.autorotate_enabled is not None and a.autorotate_enabled != b.autorotate_enabled:
        return False
    if (a.autorotate_interval_s is None) != (b.autorotate_interval_s is None):
        return False
    if a.autorotate_interval_s is not None and a.autorotate_interval_s != b.autorotate_interval_s:
        return False
    if a.theme_mode != b.theme_mode:
        return False
    if (a.pet_enabled is None) != (b.pet_enabled is None):
        return False
    if a.pet_enabled is not None and a.pet_enabled != b.pet_enabled:
        return False
    if (a.panel_enabled is None) != (b.panel_enabled is None):
        return False
    if a.panel_enabled is not None and a.panel_enabled != b.panel_enabled:
        return False
    if (a.pet_species is None) != (b.pet_species is None):
        return False
    if a.pet_species is not None and a.pet_species != b.pet_species:
        return False
    if a.pet_name != b.pet_name:
        return False
    am = a.gemini_models or []
    bm = b.gemini_models or []
    if am != bm:
        return False
    if (a.log_enabled is None) != (b.log_enabled is None):
        return False
    if a.log_enabled is not None and a.log_enabled != b.log_enabled:
        return False
    if (
        a.firmware_url != b.firmware_url
        or a.firmware_sha256 != b.firmware_sha256
        or a.firmware_version != b.firmware_version
        or a.firmware_manifest_b64 != b.firmware_manifest_b64
        or a.firmware_manifest_sig_b64 != b.firmware_manifest_sig_b64
        or a.min_secure_version != b.min_secure_version
    ):
        return False
    return True
