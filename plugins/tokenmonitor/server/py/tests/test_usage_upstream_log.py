"""Upstream failures must leave a trace in the broker log: one line when they
start, one when they stop. Same rule as the Go and JS caches."""

import asyncio
import logging

from tmon_mcp import usage


class _Stub:
    def __init__(self):
        self.fail = True

    async def fetch(self, session):
        if self.fail:
            raise usage.RateLimited(600)
        return usage.Snapshot()


def test_logged_once_and_recovery(caplog):
    stub = _Stub()
    c = usage.Cache(30, {"x": stub})
    now = [1_700_000_000.0]
    c._now = lambda: now[0]

    async def run():
        for _ in range(3):
            try:
                await c.get(None, "x")
            except usage.UsageError:
                pass
            now[0] += 601
        stub.fail = False
        await c.get(None, "x")
        now[0] += 31
        await c.get(None, "x")

    with caplog.at_level(logging.INFO, logger="tmon_mcp.usage"):
        asyncio.run(run())
    lines = [r.getMessage() for r in caplog.records]
    assert len(lines) == 2, lines
    assert "x" in lines[0] and "600s" in lines[0]
    assert "ok again" in lines[1]
