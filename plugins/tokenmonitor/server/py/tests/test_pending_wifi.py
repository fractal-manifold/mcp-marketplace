"""Registry rules around WiFi, unreadable records and unknown devices, plus the
[security] window. Mirror of Go pending_wifi_test.go / security_window_test.go
and JS pending_wifi.test.js."""

from __future__ import annotations

from pathlib import Path

import pytest

from tmon_mcp import auth, config
from tmon_mcp.registry.store import ConfigPayload, NotFound, Registry

DEV = "ab12cd34"


@pytest.fixture
def reg(tmp_path: Path) -> Registry:
    r = Registry(str(tmp_path / "devices"))
    r.register(DEV, ConfigPayload(psk_hex="ab" * 32, city="Madrid"))
    return r


def _promote(r: Registry, version: int):
    assert r.maybe_promote(DEV, version, False)
    return r.load(DEV).active.payload


def test_applied_wifi_is_not_resent_and_survives(reg: Registry):
    dev = reg.set_pending(DEV, ConfigPayload(wifi_ssid="Office", wifi_pass="officepass"))
    assert _promote(reg, dev.pending.payload.version).wifi_ssid == "Office"

    p = reg.set_pending(DEV, ConfigPayload(city="Paris")).pending.payload
    assert (p.wifi_ssid, p.wifi_pass) == ("", "")
    a = _promote(reg, p.version)
    assert (a.city, a.wifi_ssid) == ("Paris", "Office")


def test_unapplied_wifi_survives_an_amendment(reg: Registry):
    reg.set_pending(DEV, ConfigPayload(wifi_ssid="Office", wifi_pass="officepass"))
    p = reg.set_pending(DEV, ConfigPayload(city="Paris")).pending.payload
    assert (p.wifi_ssid, p.wifi_pass, p.city) == ("Office", "officepass", "Paris")


def test_noop_makes_no_version_with_wifi_active(reg: Registry):
    dev = reg.set_pending(DEV, ConfigPayload(wifi_ssid="Office", wifi_pass="officepass"))
    _promote(reg, dev.pending.payload.version)
    assert reg.set_pending(DEV, ConfigPayload(city="Madrid")).pending is None


def test_recorded_wifi_after_the_device_moved(reg: Registry):
    dev = reg.set_pending(DEV, ConfigPayload(wifi_ssid="Home", wifi_pass="homepass"))
    _promote(reg, dev.pending.payload.version)

    def report(*ssids):
        reg.report_settings(DEV, wifi_known=[{"ssid": s, "verified": True, "open": False} for s in ssids])

    report("Home", "Office")
    assert reg.set_pending(DEV, ConfigPayload(wifi_ssid="Home")).pending is None
    report("Office", "Home")
    assert reg.set_pending(DEV, ConfigPayload(wifi_ssid="Home")).pending.payload.wifi_ssid == "Home"


def test_unknown_device_leaves_no_lock(reg: Registry, tmp_path: Path):
    with pytest.raises(NotFound):
        reg.load("deadbeef")
    with pytest.raises(NotFound):
        reg.psks_for("deadbeef")
    assert not (tmp_path / "devices" / "deadbeef.toml.lock").exists()


@pytest.mark.parametrize("bad", ["CWM-\udcff"])
def test_refused_save_leaves_the_record_alone(reg: Registry, tmp_path: Path, bad: str):
    path = tmp_path / "devices" / f"{DEV}.toml"
    before = path.read_bytes()
    with pytest.raises(Exception):
        reg.set_serial(DEV, bad, "")
    assert path.read_bytes() == before
    assert not Path(str(path) + ".tmp").exists()
    reg.load(DEV)


def test_control_characters_round_trip(reg: Registry):
    ssid = "a\x01b\x02c\x7f\x1f\"'\\\n\td"
    reg.set_pending(DEV, ConfigPayload(wifi_ssid=ssid, wifi_pass="pw"))
    assert reg.load(DEV).pending.payload.wifi_ssid == ssid


@pytest.mark.parametrize("skew,ttl,want_skew,want_ttl", [
    (60, 300, 60, 300), (60, 30, 60, 120), (600, 300, 600, 1200),
    (0, 300, 60, 300), (-5, 0, 60, 300), (60, -1, 60, 300),
])
def test_nonce_ttl_covers_the_timestamp_window(tmp_path, skew, ttl, want_skew, want_ttl):
    p = tmp_path / "c.toml"
    p.write_text(
        f'[auth]\npsk_passphrase = "long-enough-secret"\n\n[security]\n'
        f"max_timestamp_skew_seconds = {skew}\nnonce_cache_ttl_seconds = {ttl}\n")
    s = config.load(str(p)).security
    assert (s.max_timestamp_skew_seconds, s.nonce_cache_ttl_seconds) == (want_skew, want_ttl)


@pytest.mark.parametrize("path", ["/usage/ñ", "/usage/\udcff"])
def test_non_ascii_path_is_a_bad_signature_not_a_crash(path):
    with pytest.raises(auth.AuthError):
        auth.verify(b"k" * 32, "GET", path, "1000", "0" * 32, "0" * 64, cache=auth.NonceCache(300), now=1000.0)


def test_non_ascii_path_is_signed_as_utf8():
    import hashlib
    import hmac
    want = hmac.new(b"k", "GET\n/usage/ñ\n1\nn\n\n".encode("utf-8"), hashlib.sha256).hexdigest()
    assert auth.compute_signature(b"k", "GET", "/usage/ñ", "1", "n") == want
