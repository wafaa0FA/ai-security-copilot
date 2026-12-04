"""Local MITRE ATT&CK reference (curated subset, own short descriptions).

ATT&CK(R) is a registered trademark of The MITRE Corporation; technique ids and names are used
for reference. See https://attack.mitre.org for the authoritative knowledge base.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).parent / "data" / "mitre_subset.json"


@lru_cache(maxsize=1)
def _all() -> dict[str, dict]:
    return {t["id"]: t for t in json.loads(DATA.read_text(encoding="utf-8"))}


def get(technique_id: str) -> dict | None:
    return _all().get(technique_id)


def exists(technique_id: str) -> bool:
    return technique_id in _all()


def all_techniques() -> list[dict]:
    return list(_all().values())


def search(query: str, limit: int = 10) -> list[dict]:
    q = query.lower().strip()
    if not q:
        return all_techniques()[:limit]
    scored = []
    for t in _all().values():
        hay = " ".join([t["id"], t["name"], t["tactic"], t["summary"], t["detection"]]).lower()
        score = sum(hay.count(w) for w in q.split()) + (5 if q == t["id"].lower() else 0)
        if score:
            scored.append((score, t))
    return [t for _, t in sorted(scored, key=lambda x: -x[0])][:limit]


def url(technique_id: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"
