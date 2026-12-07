"""Sanctions-style name screening with fuzzy matching (rapidfuzz).

The bundled list is synthetic (generated fictional names, see
scripts/make_sanctions_list.py). Point SQP_SANCTIONS_FILE at a real
consolidated list (one name per line, or CSV with a `name` column) to use one.
"""

from __future__ import annotations

import csv
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from rapidfuzz import fuzz, process, utils

DEFAULT_LIST = Path(__file__).resolve().parents[2] / "data" / "sanctions_synthetic.csv"


def normalise(name: str) -> str:
    """Strip accents, punctuation and case so 'Jöhn  O'Neil' ~ 'john oneil'."""
    s = unicodedata.normalize("NFKD", name)
    s = "".join(c for c in s if not unicodedata.combining(c))
    return " ".join(utils.default_process(s.replace("'", "").replace("-", " ")).split())


@dataclass(frozen=True)
class Hit:
    name: str
    score: float


class SanctionsScreener:
    def __init__(self, names: list[str], threshold: float = 88.0) -> None:
        self.names = names
        self._norm = [normalise(n) for n in names]
        self.threshold = threshold

    @classmethod
    def from_file(cls, path: str | Path | None = None, threshold: float = 88.0) -> SanctionsScreener:
        p = Path(path) if path else DEFAULT_LIST
        with open(p, encoding="utf-8", newline="") as f:
            if p.suffix == ".csv":
                names = [r["name"] for r in csv.DictReader(f) if r.get("name")]
            else:
                names = [ln.strip() for ln in f if ln.strip()]
        return cls(names, threshold)

    def screen(self, full_name: str, limit: int = 3) -> list[Hit]:
        """Matches at or above the threshold, best first.

        token_sort_ratio handles swapped given/family names; WRatio alone gives
        too many partial hits on short names, so the score is the lower of the two.
        """
        q = normalise(full_name)
        if not q:
            return []
        cands = process.extract(
            q, self._norm, scorer=fuzz.token_sort_ratio, limit=limit, score_cutoff=self.threshold
        )
        out = []
        for _, score, idx in cands:
            s = min(score, fuzz.WRatio(q, self._norm[idx]))
            if s >= self.threshold:
                out.append(Hit(self.names[idx], round(float(s), 1)))
        return out
