from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from app.core.config import Settings
from app.main import create_app


def motor_body(**over: Any) -> dict[str, Any]:
    b: dict[str, Any] = {
        "line": "motor",
        "channel": "online",
        "customer": {"full_name": "Anna Kowalska", "birth_date": "1990-04-12", "email": "anna@example.com"},
        "risk": {
            "Area": "C",
            "VehPower": 6,
            "VehAge": 4,
            "DrivAge": 36,
            "BonusMalus": 50,
            "VehBrand": "B12",
            "VehGas": "Regular",
            "Density": 1200,
            "Region": "R24",
            "MultiCar": "N",
        },
    }
    for k, v in over.items():
        if k in ("customer", "risk"):
            b[k] = {**b[k], **v}
        else:
            b[k] = v
    return b


def home_body() -> dict[str, Any]:
    return {
        "line": "home",
        "customer": {"full_name": "Jan Nowak", "birth_date": "1975-01-30", "email": "jan@example.org"},
        "risk": {
            "property_type": "house",
            "construction": "brick",
            "flood_zone": "low",
            "claims_last_5y": 1,
            "postcode_zone": 3,
            "sum_insured": 450000,
            "year_built": 1985,
            "alarm": "monitored",
        },
    }


def health_body() -> dict[str, Any]:
    return {
        "line": "health",
        "customer": {"full_name": "Maria Lopez", "birth_date": "1980-06-01", "email": "maria@example.net"},
        "risk": {
            "age": 46,
            "smoker": False,
            "bmi": 24.0,
            "pre_existing_conditions": 0,
            "plan": "silver",
            "deductible": 250,
            "region": "capital",
        },
    }


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(env="test", database_url=SecretStr(f"sqlite+aiosqlite:///{tmp_path / 't.db'}"))


@pytest.fixture
async def client(settings: Settings) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            yield c
