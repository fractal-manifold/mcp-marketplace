"""The pending is sealed with the PSK that authenticated the poll.

Mirror of Go's TestDeviceSync_PendingSealedWithKeyThatAuthenticated and the JS
test of the same name: a device that took a rotation under version N, whose
pending was renumbered before it acknowledged N, signs with the new key — and
used to get every later pending sealed with the old one, failing its GCM tag
check forever (02c4777c, 2026-11-25). compat/SECURITY.md ("Response").
"""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer

from tmon_mcp import auth, spend, usage
from tmon_mcp.broker import server as broker_server
from tmon_mcp.config import Config
from tmon_mcp.registry import crypto as reg_crypto
from tmon_mcp.registry.store import ConfigPayload, Registry
from tmon_mcp.state import State

ID = "ab12cd34"
ACTIVE_HEX = "aa" * 32
NEW_HEX = "bb" * 32
ACTIVE = bytes.fromhex(ACTIVE_HEX)
NEW = bytes.fromhex(NEW_HEX)

_nonce = 0


def _headers(psk: bytes, observed: int) -> dict[str, str]:
    global _nonce
    _nonce += 1
    nonce = f"{_nonce:032x}"
    ts = str(int(time.time()))
    ver = str(observed)
    return {
        "X-Tmon-Timestamp": ts,
        "X-Tmon-Nonce": nonce,
        "X-Tmon-Device": ID,
        "X-Tmon-Config-Version": ver,
        "X-Tmon-Fw-Version": "1.0.1",
        "X-Tmon-Signature": auth.compute_signature(
            psk, "GET", f"/device/{ID}/sync", ts, nonce, ID, ver),
    }


async def _poll(client, psk: bytes, observed: int) -> dict | None:
    resp = await client.get(f"/device/{ID}/sync", headers=_headers(psk, observed))
    assert resp.status == 200, await resp.text()
    return (await resp.json()).get("pending")


def _open(pending: dict, psk: bytes) -> dict:
    assert pending.get("enc") == "gcm"
    pt = reg_crypto.decrypt_pending_gcm(
        psk,
        base64.b64decode(pending["nonce_b64"]),
        base64.b64decode(pending["payload_b64"]),
        pending["version"],
    )
    return json.loads(pt)


async def test_pending_sealed_with_key_that_authenticated(tmp_path: Path):
    reg = Registry(str(tmp_path / "devices"))
    reg.register(ID, ConfigPayload(psk_hex=ACTIVE_HEX, broker_url="http://x", city="Madrid"))
    taken = reg.set_pending(ID, ConfigPayload(psk_hex=NEW_HEX)).pending.payload.version

    cfg = Config()
    cfg.psk_bytes = b"psk-32-bytes-of-secret-material!"
    cache = auth.NonceCache(cfg.security.nonce_cache_ttl_seconds)
    app = broker_server.make_app(cfg, cache, State(), None, reg, usage.Cache(30, {}), spend.Cache(300, {}))
    async with TestClient(TestServer(app)) as client:
        # An ordinary poll gets the rotation sealed with the ACTIVE key: the
        # new key never travels under itself to a device that lacks it.
        p = await _poll(client, ACTIVE, 1)
        assert p is not None
        assert _open(p, ACTIVE)["psk_hex"] == NEW_HEX

        # Renumbered before the device acknowledges the number it took.
        reg.set_pending(ID, ConfigPayload(city="Paris"))

        # The device, on the new key, reports that number.
        p = await _poll(client, NEW, taken)
        assert p is not None and p["version"] > taken
        payload = _open(p, NEW)  # raised InvalidTag before the fix
        assert payload["city"] == "Paris" and payload["psk_hex"] == NEW_HEX
        dev = reg.load(ID)
        assert dev.active.payload.psk_hex == ACTIVE_HEX and dev.pending is not None

        # It re-takes the pending and acknowledges that number: converged.
        assert await _poll(client, NEW, p["version"]) is None
    dev = reg.load(ID)
    assert dev.pending is None
    assert dev.active.payload.psk_hex == NEW_HEX
    assert dev.active.payload.version == p["version"]
