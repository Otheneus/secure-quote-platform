"""Full flow against real Postgres and Redis containers (Testcontainers)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterator

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import text

from app.core.cache import RedisStore
from app.core.config import Settings
from app.db.models import create_schema, make_engine
from app.main import create_app
from tests.conftest import home_body, motor_body

pytestmark = pytest.mark.integration

tc_pg = pytest.importorskip("testcontainers.postgres")
tc_redis = pytest.importorskip("testcontainers.redis")


@pytest.fixture(scope="module")
def containers() -> Iterator[tuple[str, str]]:
    try:
        pg = tc_pg.PostgresContainer("postgres:17-alpine", driver="psycopg")
        rd = tc_redis.RedisContainer("redis:7-alpine")
        pg.start()
    except Exception as e:  # noqa: BLE001
        pytest.skip(f"Docker not available: {e}")
    rd.start()
    url = pg.get_connection_url().replace("postgresql+psycopg://", "postgresql+psycopg_async://")
    redis_url = f"redis://{rd.get_container_host_ip()}:{rd.get_exposed_port(6379)}/0"
    yield url, redis_url
    rd.stop()
    pg.stop()


@pytest.fixture
async def pg_client(containers: tuple[str, str]) -> AsyncIterator[tuple[httpx.AsyncClient, object]]:
    url, redis_url = containers
    s = Settings(env="test", database_url=SecretStr(url), redis_url=redis_url)
    app = create_app(s)
    async with app.router.lifespan_context(app):
        await app.state.store.r.flushdb()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
            yield c, app


async def test_quote_persisted_in_postgres(pg_client: tuple[httpx.AsyncClient, object]) -> None:
    c, app = pg_client
    q = (await c.post("/v1/quotes", json=home_body())).json()
    async with app.state.engine.connect() as conn:  # type: ignore[attr-defined]
        row = (
            await conn.execute(
                text("select status, premium, customer_ref from quotes where id = :i"), {"i": q["id"]}
            )
        ).one()
    assert row.status == "issued" and row.premium == q["premium"] and len(row.customer_ref) == 24
    assert (await c.get("/readyz")).json() == {"status": "ok", "db": "ok", "cache": "ok"}


async def test_redis_cache_and_counters(pg_client: tuple[httpx.AsyncClient, object]) -> None:
    c, app = pg_client
    a = (await c.post("/v1/quotes", json=motor_body())).json()
    b = (await c.post("/v1/quotes", json=motor_body())).json()
    assert b["cached"] is True and b["id"] == a["id"]
    store: RedisStore = app.state.store  # type: ignore[attr-defined]
    assert await store.hit("t:c", 60) == 1 and await store.hit("t:c", 60) == 2
    assert await store.add_member("t:s", "x", 60) == 1 and await store.add_member("t:s", "y", 60) == 2
    assert await store.get("missing") is None
    assert 0 < await store.r.ttl("t:c") <= 60


async def test_concurrent_schema_creation(containers: tuple[str, str]) -> None:
    """Regression: two workers starting at once used to crash on CREATE TABLE."""
    url, _ = containers
    engines = [make_engine(url) for _ in range(8)]
    for e in engines:  # warm the pools so every create_schema starts at the same time
        async with e.connect() as c:
            await c.execute(text("SELECT 1"))
    for _ in range(5):
        async with engines[0].begin() as c:
            await c.execute(text("DROP TABLE IF EXISTS quotes"))
        await asyncio.gather(*(create_schema(e) for e in engines))
    for e in engines:
        await e.dispose()
