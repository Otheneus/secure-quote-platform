from __future__ import annotations

from datetime import date

import pytest

from app.core.cache import MemoryStore
from app.verification.checks import Verification, age_on, customer_ref, verify
from app.verification.sanctions import SanctionsScreener, normalise

SCREENER = SanctionsScreener.from_file()
TODAY = date(2026, 12, 7)


def test_normalise() -> None:
    assert normalise("  Jöhn O'Neil-Smith ") == "john oneil smith"


def test_synthetic_list_loaded() -> None:
    assert len(SCREENER.names) == 5000


@pytest.mark.parametrize(
    "q",
    ["Viktor Sokolov", "SOKOLOV, Viktor", "Viktor Sokolow", "Víktor Sokolov"],
)
def test_screen_hits_variants(q: str) -> None:
    assert "Viktor Sokolov" in SCREENER.names
    hits = SCREENER.screen(q)
    assert hits and hits[0].name == "Viktor Sokolov"


@pytest.mark.parametrize("q", ["Anna Kowalska", "Jan Nowak", "Viktor", "", "!!"])
def test_screen_no_false_hit(q: str) -> None:
    assert SCREENER.screen(q) == []


def test_screen_from_txt(tmp_path) -> None:  # type: ignore[no-untyped-def]
    p = tmp_path / "l.txt"
    p.write_text("Ivan Petrov\n\n", encoding="utf-8")
    assert SanctionsScreener.from_file(p).screen("Petrov Ivan")[0].score >= 95.0


def test_customer_ref_is_stable_and_normalised() -> None:
    a = customer_ref("Anna Kowalska", date(1990, 1, 1))
    assert a == customer_ref("  anna  KOWALSKA", date(1990, 1, 1)) and len(a) == 24


def test_age_on() -> None:
    assert age_on(date(2000, 12, 8), TODAY) == 25
    assert age_on(date(2000, 12, 7), TODAY) == 26


def test_outcome_escalation() -> None:
    v = Verification()
    v.add("x", None)
    assert v.outcome == "clear"
    v.add("y", "block")
    v.add("z")
    assert v.outcome == "block" and v.flags == ["x", "y", "z"]


async def _verify(store: MemoryStore | None = None, **kw: object) -> Verification:
    args: dict[str, object] = dict(
        full_name="Anna Kowalska",
        birth_date=date(1990, 4, 12),
        email="anna@example.com",
        risk={"DrivAge": 36},
        line="motor",
        screener=SCREENER,
        counter=store or MemoryStore(),
        risk_fingerprint="fp1",
        today=TODAY,
    )
    args.update(kw)
    return await verify(**args)  # type: ignore[arg-type]


async def test_clear() -> None:
    v = await _verify()
    assert v.outcome == "clear" and v.flags == []


@pytest.mark.parametrize(
    ("kw", "flag", "outcome"),
    [
        ({"email": "not-an-email"}, "email_invalid", "refer"),
        ({"email": "x@mailinator.com"}, "email_disposable", "refer"),
        ({"birth_date": date(2010, 1, 1), "risk": {}}, "customer_under_18", "block"),
        ({"risk": {"DrivAge": 50}}, "driver_age_mismatch", "refer"),
        ({"line": "health", "risk": {"age": 70}}, "insured_age_mismatch", "refer"),
        ({"full_name": "Viktor Sokolov"}, "sanctions_match", "block"),
    ],
)
async def test_flags(kw: dict[str, object], flag: str, outcome: str) -> None:
    v = await _verify(**kw)
    assert flag in v.flags and v.outcome == outcome


async def test_duplicate_velocity_and_shopping() -> None:
    s = MemoryStore()
    v = await _verify(s)
    v = await _verify(s)
    assert v.flags == ["duplicate_request"] and v.outcome == "clear"
    for i in range(5):
        v = await _verify(s, risk_fingerprint=f"fp-{i}")
    assert "quote_shopping" in v.flags and v.outcome == "refer"
    v = await _verify(s, velocity_limit=3, risk_fingerprint="fp-9")
    assert "velocity_exceeded" in v.flags
