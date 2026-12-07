from __future__ import annotations

import json
import math
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from app.rating.engine import RateRegistry, factor_value, price, round_cents
from app.rating.spec import Factor, Loadings, Product

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "motor_parity.json"
REG = RateRegistry()


def test_registry_has_three_lines() -> None:
    assert set(REG.products) == {"motor", "home", "health"}
    d = {x["line"]: x for x in REG.describe()}
    assert d["motor"]["version"] == "2026.2"
    assert len(d["home"]["hash"]) == 16


def test_motor_matches_mini_hx_to_the_cent() -> None:
    """500 random policies priced by mini-hx's interpreter; same premiums here."""
    cases = json.loads(GOLDEN.read_text())
    p = REG.get("motor")
    bad = [c for c in cases if price(p, c["rec"]).premium != c["premium"]]
    assert bad == []


def test_breakdown_reproduces_premium() -> None:
    p = REG.get("home")
    rec = {
        "property_type": "flat",
        "construction": "timber",
        "flood_zone": "high",
        "claims_last_5y": 2,
        "postcode_zone": 5,
        "sum_insured": 800000,
        "year_built": 1900,
        "alarm": "monitored",
        "channel": "online",
    }
    b = price(p, rec)
    freq = b.frequency_base * math.prod(b.frequency_factors.values())
    sev = b.severity_base * math.prod(b.severity_factors.values())
    assert freq == pytest.approx(b.expected_frequency)
    gross = (freq * sev * p.paid_claim_ratio * p.large_loss_load + p.loadings.fixed_expense) / (
        1 - p.loadings.expense_ratio - p.loadings.profit_margin
    )
    mult = max((1 - 0.07) * (1 - 0.05), 1 - p.max_total_discount)
    assert b.premium == round_cents(gross * mult)
    d = b.as_dict()
    assert set(d["discounts"]) == {"monitored_alarm", "online"}
    assert d["premium"] == b.premium


def test_min_and_max_premium_bounds() -> None:
    p = REG.get("health")
    low = {
        "age": 18,
        "smoker": False,
        "bmi": 22,
        "pre_existing_conditions": 0,
        "plan": "bronze",
        "deductible": 1000,
        "region": "east",
        "channel": "online",
    }
    pmin = p.model_copy(update={"min_premium": 400.0})
    b = price(pmin, low)
    assert b.premium == 400.0 and b.floor_or_cap == "min_premium"
    pm = p.model_copy(update={"max_premium": 300.0})
    hi = {**low, "age": 85, "smoker": True, "plan": "gold", "pre_existing_conditions": 5, "deductible": 0}
    assert price(pm, hi).floor_or_cap == "max_premium"


def test_missing_variable_raises() -> None:
    with pytest.raises(KeyError, match="missing rating variables"):
        price(REG.get("motor"), {"Area": "C"})


@pytest.mark.parametrize(
    ("f", "x", "want"),
    [
        (Factor(name="l", type="lookup", variable="v", table={"a": 2.0}, default=0.5), "zz", 0.5),
        (Factor(name="b", type="band", variable="v", edges=[0, 10], factors=[1.0, 2.0]), -5, 1.0),
        (Factor(name="b", type="band", variable="v", edges=[0, 10], factors=[1.0, 2.0]), 10, 2.0),
        (Factor(name="p", type="power", variable="v", exponent=1.0, ref=2.0, clip=(1, 4)), 100, 2.0),
        (Factor(name="i", type="interp", variable="v", x=[0, 10], y=[1.0, 3.0]), 5, 2.0),
        (Factor(name="i", type="interp", variable="v", x=[0, 10], y=[1.0, 3.0]), 50, 3.0),
        (Factor(name="i", type="interp", variable="v", x=[0, 10], y=[1.0, 3.0], cap=1.5), 5, 1.5),
        (Factor(name="i", type="interp", variable="v", x=[0, 10], y=[1.0, 3.0], floor=1.2), -1, 1.2),
    ],
)
def test_factor_types(f: Factor, x: object, want: float) -> None:
    assert factor_value(f, x) == pytest.approx(want)


def test_spec_validation() -> None:
    with pytest.raises(ValidationError, match="'table' required"):
        Factor(name="x", type="lookup", variable="v")
    with pytest.raises(ValidationError, match="length mismatch"):
        Factor(name="x", type="band", variable="v", edges=[0, 1], factors=[1.0])
    with pytest.raises(ValidationError, match="increasing"):
        Factor(name="x", type="band", variable="v", edges=[1, 0], factors=[1.0, 1.0])
    with pytest.raises(ValidationError, match="x must be increasing"):
        Factor(name="x", type="interp", variable="v", x=[1, 0], y=[1.0, 1.0])
    with pytest.raises(ValidationError, match="must be < 1"):
        Loadings(expense_ratio=0.6, profit_margin=0.5)


def test_content_hash_changes_with_rates() -> None:
    p = REG.get("motor")
    q = Product.model_validate({**p.model_dump(), "min_premium": 151.0})
    assert p.content_hash() != q.content_hash()


@settings(max_examples=200, deadline=None)
@given(bm=st.integers(50, 229), drv=st.integers(18, 99))
def test_motor_premium_monotone_in_bonus_malus(bm: int, drv: int) -> None:
    p = REG.get("motor")
    rec = {
        "Area": "D",
        "VehPower": 7,
        "VehAge": 3,
        "DrivAge": drv,
        "VehBrand": "B1",
        "VehGas": "Diesel",
        "Density": 500,
        "Region": "R11",
        "MultiCar": "N",
        "Channel": "broker",
    }
    assert price(p, {**rec, "BonusMalus": bm}).premium <= price(p, {**rec, "BonusMalus": bm + 1}).premium
