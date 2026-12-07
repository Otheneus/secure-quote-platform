"""Quote storage. No names or emails are stored: only the pseudonymous customer_ref."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Float, Index, String, text
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


def _now() -> datetime:
    return datetime.now(UTC)


class Quote(Base):
    __tablename__ = "quotes"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    line: Mapped[str] = mapped_column(String(16))
    rate_version: Mapped[str] = mapped_column(String(32))
    customer_ref: Mapped[str] = mapped_column(String(24), index=True)
    request_hash: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(8))
    premium: Mapped[float | None] = mapped_column(Float, nullable=True)
    currency: Mapped[str] = mapped_column(String(3))
    risk: Mapped[dict[str, Any]] = mapped_column(JSON)
    breakdown: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    verification: Mapped[dict[str, Any]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    __table_args__ = (Index("ix_quotes_created", "created_at"),)


def make_engine(url: str) -> AsyncEngine:
    kw: dict[str, Any] = {"pool_pre_ping": True}
    if not url.startswith("sqlite"):
        kw.update(pool_size=10, max_overflow=20)
    return create_async_engine(url, **kw)


def make_sessionmaker(engine: AsyncEngine) -> async_sessionmaker:  # type: ignore[type-arg]
    return async_sessionmaker(engine, expire_on_commit=False)


SCHEMA_LOCK_ID = 0x5A9_0001


async def create_schema(engine: AsyncEngine) -> None:
    """Idempotent and safe when several workers/replicas start at once.

    Without the advisory lock two uvicorn workers race on CREATE TABLE and one
    dies with a UniqueViolation on pg_type (found in the first load test).
    """
    async with engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            await conn.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": SCHEMA_LOCK_ID})
        await conn.run_sync(Base.metadata.create_all)
