from __future__ import annotations

import pytest
from pydantic import SecretStr

from app.core import config
from app.core.cache import MemoryStore
from app.core.config import Settings


async def test_memory_store_ttl(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [100.0]
    monkeypatch.setattr(MemoryStore, "_now", staticmethod(lambda: now[0]))
    s = MemoryStore()
    await s.set("k", b"v", 10)
    await s.set("zero", b"v", 0)
    assert await s.get("k") == b"v" and await s.get("zero") is None
    assert await s.hit("c", 10) == 1 and await s.hit("c", 10) == 2
    assert await s.add_member("m", "a", 10) == 1 and await s.add_member("m", "a", 10) == 1
    now[0] = 111.0
    assert await s.get("k") is None
    assert await s.hit("c", 10) == 1
    assert await s.add_member("m", "b", 10) == 1
    assert await s.ping()
    await s.close()


def test_api_key_set() -> None:
    assert Settings(api_keys=SecretStr(" a, b ,,")).api_key_set() == {"a", "b"}


def test_prod_requires_api_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    config.get_settings.cache_clear()
    monkeypatch.setenv("SQP_ENV", "prod")
    monkeypatch.delenv("SQP_API_KEYS", raising=False)
    with pytest.raises(RuntimeError, match="SQP_API_KEYS"):
        config.get_settings()
    monkeypatch.setenv("SQP_API_KEYS", "k1")
    config.get_settings.cache_clear()
    assert config.get_settings().api_key_set() == {"k1"}
    config.get_settings.cache_clear()


def test_telemetry_off_without_connection_string() -> None:
    from app.core.telemetry import setup_telemetry

    assert setup_telemetry(None) is False
