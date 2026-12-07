"""Quote load test. A fixed pool of distinct requests so repeat traffic can hit the cache.

SQP_POOL   number of distinct quote requests (default 200)
SQP_API_KEY  sent as X-API-Key when set
"""

from __future__ import annotations

import os
import random

from locust import FastHttpUser, between, task

POOL = int(os.environ.get("SQP_POOL", "200"))
KEY = os.environ.get("SQP_API_KEY", "")
FIRST = ["Anna", "Jan", "Maria", "Piotr", "Ewa", "Tomasz", "Laura", "Marc", "Sofia", "Luca"]
LAST = ["Kowalska", "Nowak", "Lopez", "Martin", "Rossi", "Muller", "Dubois", "Silva", "Novak", "Berg"]


def make(i: int) -> dict[str, object]:
    r = random.Random(i)
    year = r.randint(1950, 2000)
    cust = {
        "full_name": f"{r.choice(FIRST)} {r.choice(LAST)} {i}",
        "birth_date": f"{year}-0{r.randint(1, 9)}-1{r.randint(0, 9)}",
        "email": f"user{i}@example.com",
    }
    age = 2026 - year
    line = ("motor", "home", "health")[i % 3]
    if line == "motor":
        risk: dict[str, object] = {
            "Area": r.choice("ABCDEF"),
            "VehPower": r.randint(4, 15),
            "VehAge": r.randint(0, 20),
            "DrivAge": age,
            "BonusMalus": r.randint(50, 150),
            "VehBrand": r.choice(["B1", "B2", "B12"]),
            "VehGas": r.choice(["Regular", "Diesel"]),
            "Density": r.randint(10, 20000),
            "Region": "R24",
        }
    elif line == "home":
        risk = {
            "property_type": r.choice(["house", "flat"]),
            "construction": "brick",
            "flood_zone": "none",
            "claims_last_5y": r.randint(0, 2),
            "postcode_zone": r.randint(1, 5),
            "sum_insured": r.randint(100, 900) * 1000,
            "year_built": r.randint(1900, 2020),
        }
    else:
        risk = {
            "age": min(max(age, 18), 85),
            "smoker": r.random() < 0.2,
            "bmi": round(r.uniform(18, 35), 1),
            "pre_existing_conditions": r.randint(0, 3),
            "plan": r.choice(["bronze", "silver", "gold"]),
            "deductible": r.choice([0, 250, 500]),
            "region": r.choice(["north", "capital"]),
        }
    return {"line": line, "channel": "online", "customer": cust, "risk": risk}


BODIES = [make(i) for i in range(POOL)]


class QuoteUser(FastHttpUser):
    wait_time = between(0, 0)

    def on_start(self) -> None:
        self.h = {"X-API-Key": KEY} if KEY else {}

    @task
    def quote(self) -> None:
        self.client.post("/v1/quotes", json=random.choice(BODIES), headers=self.h, name="POST /v1/quotes")
