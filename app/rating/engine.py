"""Price one risk under a Product spec and explain every step.

The arithmetic matches mini-hx's interpreter (frequency x severity x loads,
grossed up for expenses and profit, then discounts, floor and cap), but each
step is recorded so the API can return a premium breakdown.
"""

from __future__ import annotations

import bisect
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.rating.spec import Factor, Product, load_product

RATES_DIR = Path(__file__).resolve().parents[2] / "rates"


def factor_value(f: Factor, x: Any) -> float:
    """Relativity of one factor for value x."""
    if f.type == "lookup":
        if not (f.table is not None):
            raise ValueError("invalid rating factor spec")
        v = f.table.get(str(x), f.default)
    elif f.type == "band":
        if not (f.edges is not None and f.factors is not None):
            raise ValueError("invalid rating factor spec")
        i = max(bisect.bisect_right(f.edges, float(x)) - 1, 0)
        v = f.factors[i]
    elif f.type == "power":
        if not (f.exponent is not None):
            raise ValueError("invalid rating factor spec")
        xx = float(x)
        if f.clip:
            xx = min(max(xx, f.clip[0]), f.clip[1])
        v = (xx / f.ref) ** f.exponent
    else:  # interp
        if not (f.x is not None and f.y is not None):
            raise ValueError("invalid rating factor spec")
        xs, ys, xv = f.x, f.y, float(x)
        if xv <= xs[0]:
            v = ys[0]
        elif xv >= xs[-1]:
            v = ys[-1]
        else:
            i = bisect.bisect_right(xs, xv) - 1
            v = ys[i] + (xv - xs[i]) / (xs[i + 1] - xs[i]) * (ys[i + 1] - ys[i])
    if f.floor is not None:
        v = max(v, f.floor)
    if f.cap is not None:
        v = min(v, f.cap)
    return float(v)


def round_cents(x: float) -> float:
    return math.floor(x * 100.0 + 0.5) / 100.0


@dataclass
class Breakdown:
    product: str
    version: str
    currency: str
    frequency_base: float
    frequency_factors: dict[str, float]
    expected_frequency: float
    severity_base: float
    severity_factors: dict[str, float]
    expected_severity: float
    risk_premium: float
    expense_and_profit_load: float
    discounts: dict[str, float] = field(default_factory=dict)
    floor_or_cap: str | None = None
    premium: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        r = 6
        return {
            "product": self.product,
            "version": self.version,
            "currency": self.currency,
            "frequency": {
                "base": round(self.frequency_base, r),
                "factors": {k: round(v, r) for k, v in self.frequency_factors.items()},
                "expected": round(self.expected_frequency, r),
            },
            "severity": {
                "base": round(self.severity_base, 2),
                "factors": {k: round(v, r) for k, v in self.severity_factors.items()},
                "expected": round(self.expected_severity, 2),
            },
            "risk_premium": round_cents(self.risk_premium),
            "expense_and_profit_load": round_cents(self.expense_and_profit_load),
            "discounts": {k: round(v, 4) for k, v in self.discounts.items()},
            "floor_or_cap": self.floor_or_cap,
            "premium": self.premium,
        }


def price(p: Product, rec: dict[str, Any]) -> Breakdown:
    missing = [v for v in p.variables() if v not in rec]
    if missing:
        raise KeyError(f"missing rating variables: {missing}")
    ff = {f.name: factor_value(f, rec[f.variable]) for f in p.frequency.factors}
    sf = {f.name: factor_value(f, rec[f.variable]) for f in p.severity.factors}
    freq = p.frequency.base * math.prod(ff.values())
    sev = p.severity.base * math.prod(sf.values())
    risk = freq * sev * p.paid_claim_ratio * p.large_loss_load
    L = p.loadings
    gross = (risk + L.fixed_expense) / (1.0 - L.expense_ratio - L.profit_margin)
    disc = {d.name: d.pct for d in p.discounts if rec[d.variable] == d.equals}
    mult = max(math.prod(1.0 - v for v in disc.values()), 1.0 - p.max_total_discount)
    pr = gross * mult
    bound = None
    if pr < p.min_premium:
        pr, bound = p.min_premium, "min_premium"
    if p.max_premium is not None and pr > p.max_premium:
        pr, bound = p.max_premium, "max_premium"
    return Breakdown(
        product=p.product,
        version=p.version,
        currency=p.currency,
        frequency_base=p.frequency.base,
        frequency_factors=ff,
        expected_frequency=freq,
        severity_base=p.severity.base,
        severity_factors=sf,
        expected_severity=sev,
        risk_premium=risk,
        expense_and_profit_load=gross - risk,
        discounts=disc,
        floor_or_cap=bound,
        premium=round_cents(pr),
    )


class RateRegistry:
    """Rate tables keyed by line of business (file stem: motor, home, health)."""

    def __init__(self, rates_dir: Path = RATES_DIR) -> None:
        self.products: dict[str, Product] = {
            f.stem: load_product(f) for f in sorted(Path(rates_dir).glob("*.yaml"))
        }

    def get(self, line: str) -> Product:
        return self.products[line]

    def describe(self) -> list[dict[str, Any]]:
        return [
            {
                "line": k,
                "product": p.product,
                "version": p.version,
                "hash": p.content_hash(),
                "effective_from": p.effective_from,
                "model": p.model,
                "variables": p.variables(),
            }
            for k, p in self.products.items()
        ]
