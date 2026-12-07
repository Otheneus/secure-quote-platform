from __future__ import annotations

import uuid
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from app.core.config import Settings
from app.main import create_app
from tests.conftest import health_body, home_body, motor_body


async def test_motor_quote_issued(client: httpx.AsyncClient) -> None:
    r = await client.post("/v1/quotes", json=motor_body())
    assert r.status_code == 201, r.text
    q = r.json()
    assert q["status"] == "issued" and q["premium"] > 0 and q["currency"] == "EUR"
    assert q["breakdown"]["premium"] == q["premium"]
    assert "online" in q["breakdown"]["discounts"]
    assert q["cached"] is False and q["rate_version"] == "2026.2"
    assert r.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize("body", [home_body(), health_body()])
async def test_other_lines(client: httpx.AsyncClient, body: dict[str, Any]) -> None:
    r = await client.post("/v1/quotes", json=body)
    assert r.status_code == 201, r.text
    assert r.json()["line"] == body["line"] and r.json()["premium"] > 0


async def test_repeat_quote_served_from_cache(client: httpx.AsyncClient) -> None:
    a = (await client.post("/v1/quotes", json=motor_body())).json()
    r = await client.post("/v1/quotes", json=motor_body())
    assert r.status_code == 200
    b = r.json()
    assert b["cached"] is True and b["id"] == a["id"] and b["premium"] == a["premium"]


async def test_cache_does_not_hide_velocity(settings: Settings) -> None:
    app = create_app(settings.model_copy(update={"velocity_limit": 2}))
    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://t") as c,
    ):
        for _ in range(2):
            await c.post("/v1/quotes", json=motor_body())
        r = await c.post("/v1/quotes", json=motor_body())
    assert r.status_code == 201
    assert "velocity_exceeded" in r.json()["verification"]["flags"]
    assert r.json()["status"] == "referred"


async def test_sanctions_block_hides_match(client: httpx.AsyncClient) -> None:
    r = await client.post("/v1/quotes", json=motor_body(customer={"full_name": "Viktor Sokolov"}))
    q = r.json()
    assert q["status"] == "blocked" and q["premium"] is None and q["breakdown"] is None
    assert "Sokolov" not in r.text  # the matched list entry never leaks to the caller
    g = await client.get(f"/v1/quotes/{q['id']}")
    assert g.json()["status"] == "blocked"


async def test_referred_quote_not_cached(client: httpx.AsyncClient) -> None:
    body = motor_body(customer={"email": "x@yopmail.com"})
    a = (await client.post("/v1/quotes", json=body)).json()
    assert a["status"] == "referred"
    b = (await client.post("/v1/quotes", json=body)).json()
    assert b["cached"] is False and b["id"] != a["id"]


@pytest.mark.parametrize(
    "body",
    [
        motor_body(risk={"BonusMalus": 10}),
        motor_body(risk={"Region": "R1; DROP TABLE quotes"}),
        motor_body(risk={"extra_field": 1}),
        motor_body(line="boat"),
        motor_body(customer={"full_name": "x"}),
        motor_body(customer={"birth_date": "not-a-date"}),
    ],
)
async def test_validation_rejects(client: httpx.AsyncClient, body: dict[str, Any]) -> None:
    assert (await client.post("/v1/quotes", json=body)).status_code == 422


async def test_get_quote_and_404(client: httpx.AsyncClient) -> None:
    q = (await client.post("/v1/quotes", json=health_body())).json()
    g = await client.get(f"/v1/quotes/{q['id']}")
    assert g.status_code == 200 and g.json()["premium"] == q["premium"]
    assert (await client.get(f"/v1/quotes/{uuid.uuid4()}")).status_code == 404
    assert (await client.get("/v1/quotes/not-a-uuid")).status_code == 422


async def test_products_and_ops(client: httpx.AsyncClient) -> None:
    p = (await client.get("/v1/products")).json()
    assert {x["line"] for x in p} == {"motor", "home", "health"}
    assert (await client.get("/healthz")).json() == {"status": "ok"}
    r = await client.get("/readyz")
    assert r.status_code == 200 and r.json()["db"] == "ok"
    spec = (await client.get("/openapi.json")).json()
    assert "/v1/quotes" in spec["paths"]


async def test_body_too_large(client: httpx.AsyncClient) -> None:
    r = await client.post("/v1/quotes", content=b"x" * 20_000, headers={"content-type": "application/json"})
    assert r.status_code == 413


async def test_api_key_required(settings: Settings) -> None:
    app = create_app(settings.model_copy(update={"api_keys": SecretStr("s3cret,other")}))
    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://t") as c,
    ):
        assert (await c.get("/v1/products")).status_code == 401
        assert (await c.get("/v1/products", headers={"X-API-Key": "nope"})).status_code == 401
        assert (await c.get("/v1/products", headers={"X-API-Key": "other"})).status_code == 200
        assert (await c.get("/healthz")).status_code == 200


async def test_prod_hides_docs(settings: Settings) -> None:
    app = create_app(settings.model_copy(update={"env": "prod", "api_keys": SecretStr("k")}))
    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://t") as c,
    ):
        assert (await c.get("/docs")).status_code == 404
        assert (await c.get("/openapi.json")).status_code == 404


async def test_readyz_degraded(client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core.cache import MemoryStore

    async def boom(self: MemoryStore) -> bool:
        raise ConnectionError

    monkeypatch.setattr(MemoryStore, "ping", boom)
    r = await client.get("/readyz")
    assert r.status_code == 503 and r.json()["cache"] == "down"


async def test_wait_for_db_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    from sqlalchemy.exc import OperationalError

    from app import main

    calls = []

    async def flaky(engine: object) -> None:
        calls.append(1)
        if len(calls) < 3:
            raise OperationalError("x", {}, ConnectionRefusedError())

    monkeypatch.setattr(main, "create_schema", flaky)
    await main._wait_for_db(None, attempts=5, delay_s=0)
    assert len(calls) == 3
    calls.clear()
    with pytest.raises(OperationalError):
        await main._wait_for_db(None, attempts=2, delay_s=0)
