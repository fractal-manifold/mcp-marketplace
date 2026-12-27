"""A provider that answers too slowly is a transport error.

aiohttp raises TimeoutError for ClientTimeout, which is not a ClientError: it
used to escape as an HTTP 500 even with a last-good snapshot to serve.
"""

from __future__ import annotations

import asyncio

import pytest

from tmon_mcp import creds, usage


class _SlowSession:
    class _Ctx:
        async def __aenter__(self):
            raise asyncio.TimeoutError()

        async def __aexit__(self, *exc):
            return False

    def get(self, *_a, **_k):
        return self._Ctx()

    post = get


@pytest.fixture()
def fetchers(monkeypatch):
    monkeypatch.setattr(creds, "load", lambda _p: creds.Stored(access_token="t", expires_at_unix_ms=0))
    monkeypatch.setattr(creds.Stored, "is_expired", lambda self, now_ms: False)
    monkeypatch.setattr(creds, "load_codex", lambda _p: creds.CodexStored(access_token="t", account_id="a", expires_at_unix_ms=0))
    monkeypatch.setattr(creds.CodexStored, "is_expired", lambda self, now_ms: False)
    monkeypatch.setattr(usage.AntigravityFetcher, "_token", lambda self: "t")
    return {
        "claude": usage.ClaudeFetcher(oauth_path="/dev/null"),
        "codex": usage.CodexFetcher(auth_path="/dev/null"),
        "antigravity": usage.AntigravityFetcher(),
    }


@pytest.mark.parametrize("provider", ["claude", "codex", "antigravity"])
async def test_timeout_is_transport_and_keeps_the_stale_snapshot(fetchers, provider):
    cache = usage.Cache(ttl_seconds=10, fetchers={provider: fetchers[provider]})
    with pytest.raises(usage.Transport):
        await cache.get(_SlowSession(), provider)

    class _Good:
        async def fetch(self, session):  # noqa: ANN001
            return usage.Snapshot(session_pct=42.0)

    clock = {"t": 1000.0}
    cache._now = lambda: clock["t"]
    cache._fetchers[provider] = _Good()
    await cache.get(None, provider)
    cache._fetchers[provider] = fetchers[provider]
    clock["t"] = 1100.0
    with pytest.raises(usage.Transport) as exc:
        await cache.get(_SlowSession(), provider)
    assert exc.value.stale_snapshot.session_pct == 42.0
