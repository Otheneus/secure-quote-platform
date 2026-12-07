"""Customer verification: input sanity, fraud signals, duplicates, sanctions.

Outcome is one of:
  clear  - quote can be issued
  refer  - quote issued but flagged for a human underwriter
  block  - no premium returned (sanctions hit)
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import date
from typing import Literal, Protocol

from app.verification.sanctions import SanctionsScreener, normalise

DISPOSABLE_DOMAINS = frozenset(
    {
        "mailinator.com",
        "10minutemail.com",
        "guerrillamail.com",
        "tempmail.com",
        "yopmail.com",
        "trashmail.com",
    }
)
_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}$")

Outcome = Literal["clear", "refer", "block"]


class Counter(Protocol):
    async def hit(self, key: str, window_s: int) -> int: ...

    async def add_member(self, key: str, member: str, window_s: int) -> int: ...


@dataclass
class Verification:
    outcome: Outcome = "clear"
    flags: list[str] = field(default_factory=list)
    sanctions_hits: list[dict[str, object]] = field(default_factory=list)
    customer_ref: str = ""

    def add(self, flag: str, level: Outcome | None = "refer") -> None:
        """Record a flag; level None = informational, outcome unchanged."""
        self.flags.append(flag)
        if level is None:
            return
        rank = {"clear": 0, "refer": 1, "block": 2}
        if rank[level] > rank[self.outcome]:
            self.outcome = level


def customer_ref(full_name: str, birth_date: date) -> str:
    """Pseudonymous id: the DB never stores the name, only this hash."""
    return hashlib.sha256(f"{normalise(full_name)}|{birth_date.isoformat()}".encode()).hexdigest()[:24]


def age_on(birth_date: date, today: date) -> int:
    return today.year - birth_date.year - ((today.month, today.day) < (birth_date.month, birth_date.day))


async def verify(
    *,
    full_name: str,
    birth_date: date,
    email: str,
    risk: dict[str, object],
    line: str,
    screener: SanctionsScreener,
    counter: Counter,
    risk_fingerprint: str,
    today: date,
    duplicate_window_s: int = 86_400,
    velocity_limit: int = 20,
    variant_limit: int = 5,
) -> Verification:
    v = Verification(customer_ref=customer_ref(full_name, birth_date))

    # input sanity beyond what the schema already enforces
    if not _EMAIL.match(email):
        v.add("email_invalid")
    elif email.rsplit("@", 1)[1].lower() in DISPOSABLE_DOMAINS:
        v.add("email_disposable")
    age = age_on(birth_date, today)
    if age < 18:
        v.add("customer_under_18", "block")
    if line == "motor":
        drv = risk.get("DrivAge")
        if isinstance(drv, int) and abs(drv - age) > 1:
            v.add("driver_age_mismatch")
    if line == "health":
        a = risk.get("age")
        if isinstance(a, int) and abs(a - age) > 1:
            v.add("insured_age_mismatch")

    # fraud: quote velocity and "quote shopping" (same customer, many risk variants)
    n = await counter.hit(f"vel:{v.customer_ref}", duplicate_window_s)
    if n > velocity_limit:
        v.add("velocity_exceeded")
    same = await counter.hit(f"dup:{v.customer_ref}:{risk_fingerprint}", duplicate_window_s)
    if same > 1:
        v.add("duplicate_request", None)
    variants = await counter.add_member(f"var:{v.customer_ref}", risk_fingerprint, duplicate_window_s)
    if variants > variant_limit:
        v.add("quote_shopping")

    hits = screener.screen(full_name)
    if hits:
        v.sanctions_hits = [{"name": h.name, "score": h.score} for h in hits]
        v.add("sanctions_match", "block")
    return v
