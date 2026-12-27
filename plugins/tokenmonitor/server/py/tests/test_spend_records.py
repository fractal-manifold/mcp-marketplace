"""The whole Claude aggregation over compat/vectors/spend_records.json (shared
with the go and js suites), plus the pricing retry backoff."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from tmon_mcp import pricing, spend


def _load() -> dict:
    for parent in Path(__file__).resolve().parents:
        cand = parent / "compat" / "vectors" / "spend_records.json"
        if cand.exists():
            return json.loads(cand.read_text())
    return {"cases": []}


DATA = _load()


class _NoPrices:
    def table(self, now=None):  # noqa: ANN001
        return pricing.PriceTable({}, "none", False)


@pytest.fixture()
def vector_tz(monkeypatch):
    monkeypatch.setenv("TZ", DATA["timezone"])
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.mark.parametrize("case", DATA["cases"], ids=lambda c: c["note"])
def test_spend_record_vectors(case, tmp_path, vector_tz):
    for name, f in case["files"].items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("\n".join(f["lines"]) + "\n")
        if f.get("mtime_unix"):
            os.utime(p, (f["mtime_unix"], f["mtime_unix"]))
    ps = spend.ProviderSpend(
        str(tmp_path), lambda n: n.endswith(".jsonl"), spend.claude_records, lambda: False, _NoPrices()
    )
    for _ in range(2):  # second pass: per-file cache
        s = ps.fetch(float(case["now_unix"]))
        got = {
            "today_tokens": s.today_tokens,
            "week_tokens": s.week_tokens,
            "month_tokens": s.month_tokens,
            "models": [
                {
                    k: getattr(m, k)
                    for k in ("model", "input_tokens", "output_tokens", "cache_read_tokens", "cache_creation_tokens")
                }
                for m in s.models
            ],
        }
        assert got == case["expected"]


def test_failed_price_download_is_retried_after_ten_minutes(monkeypatch, tmp_path):
    p = pricing.Pricing("http://x", str(tmp_path / "c.json"), 24)
    state = {"calls": 0, "up": False}

    def fetch():
        state["calls"] += 1
        if not state["up"]:
            raise RuntimeError("down")
        return {"claude-x": pricing.Rate(1e-6, 2e-6, 0, 0)}

    monkeypatch.setattr(p, "_fetch_live", fetch)
    t0 = 1_800_000_000.0
    assert p.table(t0).source == "fallback"
    state["up"] = True
    assert p.table(t0 + 300).source == "fallback"
    assert state["calls"] == 1
    assert p.table(t0 + 660).source == "litellm"
    p.table(t0 + 10800)
    assert state["calls"] == 2
