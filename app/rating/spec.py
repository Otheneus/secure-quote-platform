"""Rating-product spec (YAML) and validation. Ported from mini-hx."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, model_validator


class Factor(BaseModel):
    name: str
    type: Literal["lookup", "band", "power", "interp"]
    variable: str
    # lookup
    table: dict[str, float] | None = None
    default: float = 1.0
    # band
    edges: list[float] | None = None
    factors: list[float] | None = None
    # power
    exponent: float | None = None
    ref: float = 1.0
    clip: tuple[float, float] | None = None
    # interp
    x: list[float] | None = None
    y: list[float] | None = None
    # factor-level cap / floor
    cap: float | None = None
    floor: float | None = None

    @model_validator(mode="after")
    def _check(self) -> Factor:
        need = {
            "lookup": ["table"],
            "band": ["edges", "factors"],
            "power": ["exponent"],
            "interp": ["x", "y"],
        }
        for k in need[self.type]:
            if getattr(self, k) is None:
                raise ValueError(f"factor {self.name}: '{k}' required for type {self.type}")
        if self.type == "band" and self.edges is not None and self.factors is not None:
            if len(self.edges) != len(self.factors):
                raise ValueError(f"factor {self.name}: edges/factors length mismatch")
            if sorted(self.edges) != list(self.edges):
                raise ValueError(f"factor {self.name}: edges must be increasing")
        if (
            self.type == "interp"
            and self.x is not None
            and self.y is not None
            and (len(self.x) != len(self.y) or sorted(self.x) != list(self.x))
        ):
            raise ValueError(f"factor {self.name}: x must be increasing, same length as y")
        return self


class Component(BaseModel):
    base: float
    factors: list[Factor]


class Loadings(BaseModel):
    expense_ratio: float = Field(0.0, ge=0, lt=1)
    profit_margin: float = Field(0.0, ge=0, lt=1)
    fixed_expense: float = Field(0.0, ge=0)

    @model_validator(mode="after")
    def _sum(self) -> Loadings:
        if self.expense_ratio + self.profit_margin >= 1:
            raise ValueError("expense_ratio + profit_margin must be < 1")
        return self


class Discount(BaseModel):
    name: str
    variable: str
    equals: str | float | int | bool
    pct: float = Field(gt=0, lt=1)


class Product(BaseModel):
    product: str
    version: str
    currency: str = "EUR"
    effective_from: str | None = None
    model: dict[str, Any] = Field(default_factory=dict)
    frequency: Component
    severity: Component
    paid_claim_ratio: float = 1.0
    large_loss_load: float = 1.0
    loadings: Loadings = Field(default_factory=Loadings)
    discounts: list[Discount] = Field(default_factory=list)
    max_total_discount: float = Field(0.3, ge=0, lt=1)
    min_premium: float = 0.0
    max_premium: float | None = None

    def variables(self) -> list[str]:
        v = [f.variable for c in (self.frequency, self.severity) for f in c.factors]
        v += [d.variable for d in self.discounts]
        return sorted(set(v))

    def content_hash(self) -> str:
        s = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(s.encode()).hexdigest()[:16]


def load_product(path: str | Path) -> Product:
    with open(path, encoding="utf-8") as f:
        return Product.model_validate(yaml.safe_load(f))
