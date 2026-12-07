"""Request/response models for /v1. Field limits are the first validation layer."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=120)]


class Customer(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: Name
    birth_date: date
    email: Annotated[str, StringConstraints(strip_whitespace=True, max_length=254)]


class MotorRisk(BaseModel):
    model_config = ConfigDict(extra="forbid")
    Area: Literal["A", "B", "C", "D", "E", "F"]
    VehPower: int = Field(ge=4, le=15)
    VehAge: int = Field(ge=0, le=60)
    DrivAge: int = Field(ge=18, le=100)
    BonusMalus: int = Field(ge=50, le=230)
    VehBrand: Literal["B1", "B2", "B3", "B4", "B5", "B6", "B10", "B11", "B12", "B13", "B14"]
    VehGas: Literal["Regular", "Diesel"]
    Density: int = Field(ge=1, le=30000)
    Region: Annotated[str, StringConstraints(pattern=r"^R\d{2}$")]
    MultiCar: Literal["Y", "N"] = "N"


class HomeRisk(BaseModel):
    model_config = ConfigDict(extra="forbid")
    property_type: Literal["house", "flat", "terraced"]
    construction: Literal["brick", "concrete", "timber"]
    flood_zone: Literal["none", "low", "medium", "high"]
    claims_last_5y: int = Field(ge=0, le=10)
    postcode_zone: int = Field(ge=1, le=5)
    sum_insured: int = Field(ge=20_000, le=5_000_000)
    year_built: int = Field(ge=1700, le=2027)
    alarm: Literal["none", "local", "monitored"] = "none"


class HealthRisk(BaseModel):
    model_config = ConfigDict(extra="forbid")
    age: int = Field(ge=18, le=85)
    smoker: bool
    bmi: float = Field(ge=12, le=70)
    pre_existing_conditions: int = Field(ge=0, le=20)
    plan: Literal["bronze", "silver", "gold"]
    deductible: Literal[0, 250, 500, 1000]
    region: Literal["north", "south", "east", "west", "capital"]


class _QuoteBase(BaseModel):
    model_config = ConfigDict(extra="forbid")
    customer: Customer
    channel: Literal["online", "broker"] = "broker"


class MotorQuoteRequest(_QuoteBase):
    line: Literal["motor"]
    risk: MotorRisk


class HomeQuoteRequest(_QuoteBase):
    line: Literal["home"]
    risk: HomeRisk


class HealthQuoteRequest(_QuoteBase):
    line: Literal["health"]
    risk: HealthRisk


QuoteRequest = Annotated[
    MotorQuoteRequest | HomeQuoteRequest | HealthQuoteRequest, Field(discriminator="line")
]


class VerificationOut(BaseModel):
    outcome: Literal["clear", "refer", "block"]
    flags: list[str]


class QuoteOut(BaseModel):
    id: uuid.UUID
    line: str
    status: Literal["issued", "referred", "blocked"]
    premium: float | None
    currency: str
    rate_version: str
    breakdown: dict[str, Any] | None
    verification: VerificationOut
    cached: bool = False
    created_at: datetime
    expires_at: datetime


class ProductOut(BaseModel):
    line: str
    product: str
    version: str
    hash: str
    effective_from: str | None
    model: dict[str, Any]
    variables: list[str]
