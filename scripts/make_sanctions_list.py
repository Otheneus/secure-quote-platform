"""Generate the synthetic sanctions list (fictional names, fixed seed)."""

from __future__ import annotations

import csv
import random
from pathlib import Path

GIVEN = [
    "Aleksandr",
    "Boris",
    "Dmitri",
    "Farid",
    "Gennadi",
    "Hamid",
    "Igor",
    "Jamal",
    "Kirill",
    "Leonid",
    "Mansur",
    "Nikolai",
    "Oleg",
    "Pavel",
    "Rashid",
    "Sergei",
    "Tariq",
    "Viktor",
    "Yusuf",
    "Zoran",
    "Anatol",
    "Bakhyt",
    "Celal",
    "Davron",
    "Emil",
    "Fyodor",
    "Gulnara",
    "Hasan",
    "Ilyas",
    "Jasur",
    "Kamal",
    "Lev",
    "Malik",
    "Nadia",
    "Olga",
    "Parviz",
    "Qasim",
    "Rustam",
    "Saida",
    "Timur",
    "Ulugbek",
    "Vadim",
    "Walid",
    "Yaroslav",
    "Zarina",
    "Arman",
    "Bogdan",
    "Cyrus",
    "Dariush",
    "Elmira",
]
FAMILY = [
    "Abramov",
    "Baranov",
    "Chernov",
    "Dragunov",
    "Efimov",
    "Fedorov",
    "Gromov",
    "Haddad",
    "Ivashkin",
    "Jaber",
    "Karimov",
    "Lebedev",
    "Mansouri",
    "Nazarov",
    "Orlov",
    "Petrenko",
    "Qureshi",
    "Rahimov",
    "Sokolov",
    "Tarasov",
    "Usmanov",
    "Volkov",
    "Yakubov",
    "Zaitsev",
    "Antonov",
    "Belov",
    "Chaudhry",
    "Davletov",
    "Ershov",
    "Faizulin",
    "Gusev",
    "Hakimi",
    "Isaev",
    "Jalilov",
    "Kuznetsov",
    "Latifi",
    "Mirzaev",
    "Novak",
    "Osipov",
    "Pavlenko",
    "Rostami",
    "Safarov",
    "Tikhonov",
    "Umarov",
    "Vasiliev",
    "Yusupov",
    "Zhukov",
    "Aliev",
    "Borisenko",
    "Demirci",
    "Erdogan",
    "Farouk",
    "Ghani",
    "Hosseini",
    "Kadyrov",
    "Lazarev",
    "Morozov",
]


OUT = Path(__file__).resolve().parents[1] / "data" / "sanctions_synthetic.csv"


def main(out: Path = OUT, n: int = 5000) -> None:
    rng = random.Random(20261207)  # noqa: S311  # nosec B311 (reproducible fixture, not security)
    seen: set[str] = set()
    while len(seen) < n:
        parts = [rng.choice(GIVEN)]
        if rng.random() < 0.4:
            parts.append(rng.choice(GIVEN))
        parts.append(rng.choice(FAMILY))
        seen.add(" ".join(parts))
    out.parent.mkdir(exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["name"])
        for name in sorted(seen):
            w.writerow([name])


if __name__ == "__main__":
    main()
