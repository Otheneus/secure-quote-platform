"""FastAPI app: versioned quote API (/v1), health probes, OpenAPI at /docs."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app import __version__
from app.api.schemas import ProductOut, QuoteOut, QuoteRequest, VerificationOut
from app.core.cache import MemoryStore, RedisStore, Store
from app.core.config import Settings, get_settings
from app.core.telemetry import setup_telemetry
from app.db.models import Quote, create_schema, make_engine, make_sessionmaker
from app.rating.engine import RateRegistry, price
from app.verification.checks import customer_ref, verify
from app.verification.sanctions import SanctionsScreener

log = logging.getLogger("sqp")
MAX_BODY_BYTES = 16 * 1024
QUOTE_VALIDITY = timedelta(days=30)


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


async def _wait_for_db(engine: Any, attempts: int = 30, delay_s: float = 1.0) -> None:
    """Retry schema setup while the database comes up (kind/compose start both at once)."""
    for i in range(attempts):
        try:
            await create_schema(engine)
            return
        except (OSError, SQLAlchemyError) as e:
            if i == attempts - 1:
                raise
            log.warning("database not ready (%s), retry %d/%d", type(e).__name__, i + 1, attempts)
            await asyncio.sleep(delay_s)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    s: Settings = app.state.settings
    setup_telemetry(
        s.appinsights_connection_string.get_secret_value() if s.appinsights_connection_string else None
    )
    app.state.engine = make_engine(s.database_url.get_secret_value())
    app.state.sessions = make_sessionmaker(app.state.engine)
    await _wait_for_db(app.state.engine)
    app.state.store = RedisStore(s.redis_url) if s.redis_url else MemoryStore()
    app.state.registry = RateRegistry()
    app.state.screener = SanctionsScreener.from_file(s.sanctions_file, s.sanctions_threshold)
    try:
        yield
    finally:
        await app.state.store.close()
        await app.state.engine.dispose()


def require_api_key(request: Request, x_api_key: Annotated[str | None, Header()] = None) -> None:
    keys: set[str] = request.app.state.settings.api_key_set()
    if not keys:  # local / test without keys configured
        return
    if not x_api_key or not any(hmac.compare_digest(x_api_key, k) for k in keys):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or missing X-API-Key")


v1 = APIRouter(prefix="/v1", tags=["v1"], dependencies=[Depends(require_api_key)])


def _to_out(q: Quote, cached: bool = False) -> QuoteOut:
    return QuoteOut(
        id=q.id,
        line=q.line,
        status=q.status,
        premium=q.premium,
        currency=q.currency,
        rate_version=q.rate_version,
        breakdown=q.breakdown,
        verification=VerificationOut(outcome=q.verification["outcome"], flags=q.verification["flags"]),
        cached=cached,
        created_at=q.created_at,
        expires_at=q.expires_at,
    )


@v1.post("/quotes", response_model=QuoteOut, status_code=status.HTTP_201_CREATED)
async def create_quote(req: QuoteRequest, request: Request, response: Response) -> QuoteOut:
    st = request.app.state
    s: Settings = st.settings
    store: Store = st.store
    product = st.registry.get(req.line)
    risk = req.risk.model_dump()
    req_hash = sha256(canonical([req.line, product.version, req.channel, req.customer.model_dump(), risk]))
    cache_key = f"quote:{req_hash}"

    cached = await store.get(cache_key) if s.cache_ttl_s else None
    if cached is not None:
        out = QuoteOut.model_validate_json(cached)
        # a cache hit still counts towards the velocity limit, so the cache can't hide abuse
        ref = customer_ref(req.customer.full_name, req.customer.birth_date)
        n = await store.hit(f"vel:{ref}", s.duplicate_window_s)
        if n <= s.velocity_limit:
            out.cached = True
            response.status_code = status.HTTP_200_OK
            return out

    rec = {**risk, "channel": req.channel, "Channel": req.channel}
    ver = await verify(
        full_name=req.customer.full_name,
        birth_date=req.customer.birth_date,
        email=req.customer.email,
        risk=risk,
        line=req.line,
        screener=st.screener,
        counter=store,
        risk_fingerprint=sha256(canonical(risk))[:16],
        today=date.today(),
        duplicate_window_s=s.duplicate_window_s,
        velocity_limit=s.velocity_limit,
    )
    if ver.outcome == "block":
        qstatus, premium, breakdown = "blocked", None, None
    else:
        b = price(product, rec)
        qstatus = "referred" if ver.outcome == "refer" else "issued"
        premium, breakdown = b.premium, b.as_dict()

    now = datetime.now(UTC)
    q = Quote(
        id=uuid.uuid4(),
        line=req.line,
        rate_version=product.version,
        customer_ref=ver.customer_ref,
        request_hash=req_hash,
        status=qstatus,
        premium=premium,
        currency=product.currency,
        risk=risk,
        breakdown=breakdown,
        # sanctions hit names stay in the DB for compliance review, never in the response
        verification={"outcome": ver.outcome, "flags": ver.flags, "sanctions_hits": ver.sanctions_hits},
        created_at=now,
        expires_at=now + QUOTE_VALIDITY,
    )
    async with st.sessions() as session:
        session.add(q)
        await session.commit()
    out = _to_out(q)
    if s.cache_ttl_s and qstatus == "issued":
        await store.set(cache_key, out.model_dump_json().encode(), s.cache_ttl_s)
    return out


@v1.get("/quotes/{quote_id}", response_model=QuoteOut)
async def get_quote(quote_id: uuid.UUID, request: Request) -> QuoteOut:
    async with request.app.state.sessions() as session:
        q = await session.get(Quote, quote_id)
    if q is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "quote not found")
    return _to_out(q)


@v1.get("/products", response_model=list[ProductOut])
async def products(request: Request) -> list[dict[str, Any]]:
    return request.app.state.registry.describe()  # type: ignore[no-any-return]


def create_app(settings: Settings | None = None) -> FastAPI:
    s = settings or get_settings()
    docs = s.env != "prod"
    app = FastAPI(
        title="secure-quote-platform",
        version=__version__,
        description="Insurance premium quotes (motor, home, health) with customer verification.",
        lifespan=lifespan,
        docs_url="/docs" if docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs else None,
    )
    app.state.settings = s
    app.include_router(v1)

    @app.middleware("http")
    async def guard(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        cl = request.headers.get("content-length")
        if cl is not None and (not cl.isdigit() or int(cl) > MAX_BODY_BYTES):
            return JSONResponse({"detail": "request body too large"}, status_code=413)
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    @app.get("/healthz", tags=["ops"])
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", tags=["ops"])
    async def readyz(request: Request) -> JSONResponse:
        checks = {}
        try:
            async with request.app.state.engine.connect() as c:
                await c.execute(text("SELECT 1"))
            checks["db"] = "ok"
        except Exception:  # noqa: BLE001 - readiness reports, never raises
            checks["db"] = "down"
        try:
            checks["cache"] = "ok" if await request.app.state.store.ping() else "down"
        except Exception:  # noqa: BLE001
            checks["cache"] = "down"
        ok = all(v == "ok" for v in checks.values())
        return JSONResponse({"status": "ok" if ok else "degraded", **checks}, status_code=200 if ok else 503)

    return app
