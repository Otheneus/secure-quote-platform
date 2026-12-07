"""Runs INSIDE a container image (started by scripts/runtime_evidence.sh, wired to real
Postgres + Redis): drive one quote per line of business through the ASGI app, then report which
Debian packages and Python distributions the process actually loaded. This is the reachability
evidence the triage tool uses.
"""

from __future__ import annotations

import asyncio
import importlib.metadata as md
import json
import subprocess  # nosec B404 - fixed argv, runs dpkg inside a throwaway container
import sys

BODIES = [
    {
        "line": "motor",
        "customer": {"full_name": "Anna K", "birth_date": "1990-04-12", "email": "a@example.com"},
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
        },
    },
    {
        "line": "home",
        "customer": {"full_name": "Jan N", "birth_date": "1975-01-30", "email": "j@example.org"},
        "risk": {
            "property_type": "house",
            "construction": "brick",
            "flood_zone": "low",
            "claims_last_5y": 1,
            "postcode_zone": 3,
            "sum_insured": 450000,
            "year_built": 1985,
        },
    },
    {
        "line": "health",
        "customer": {"full_name": "Viktor Sokolov", "birth_date": "1980-06-01", "email": "m@x.net"},
        "risk": {
            "age": 46,
            "smoker": False,
            "bmi": 24.0,
            "pre_existing_conditions": 0,
            "plan": "silver",
            "deductible": 250,
            "region": "capital",
        },
    },
]


async def call(app: object, method: str, path: str, body: bytes = b"") -> int:
    sent = False
    status = 0

    async def receive() -> dict[str, object]:
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(msg: dict[str, object]) -> None:
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])  # type: ignore[call-overload]

    hdrs = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": hdrs,
        "client": ("t", 1),
        "server": ("t", 80),
        "scheme": "http",
        "root_path": "",
    }
    await app(scope, receive, send)  # type: ignore[operator]
    return status


async def drive() -> list[int]:
    import psycopg  # noqa: F401 - make sure the production driver is loaded even if unused
    import redis.asyncio  # noqa: F401 - production cache client

    from app.main import create_app

    app = create_app()
    codes = []
    async with app.router.lifespan_context(app):
        for b in BODIES:
            codes.append(await call(app, "POST", "/v1/quotes", json.dumps(b).encode()))
        codes.append(await call(app, "GET", "/readyz"))
        codes.append(await call(app, "GET", "/openapi.json"))
    return codes


def main() -> None:
    codes = asyncio.run(drive())
    libs = set()
    with open("/proc/self/maps") as f:
        for ln in f:
            parts = ln.split()
            if len(parts) >= 6 and parts[5].startswith("/") and ".so" in parts[5]:
                libs.add(parts[5])
    pkgs: set[str] = set()
    for lib in sorted(libs):
        r = subprocess.run(["dpkg", "-S", lib], capture_output=True, text=True, check=False)  # noqa: S603,S607  # nosec
        for line in r.stdout.splitlines():
            pkgs.update(p.strip().split(":")[0] for p in line.split(": ")[0].split(","))
    mods = {m.split(".")[0] for m in sys.modules}
    dists = set()
    for d, tops in md.packages_distributions().items():
        if d in mods:
            dists.update(t.lower() for t in tops)
    print(
        json.dumps(
            {
                "status_codes": codes,
                "os_packages": sorted(pkgs),
                "python_dists": sorted(dists),
                "shared_objects": len(libs),
            }
        )
    )


main()
