"""Known LLM package hallucinations (slopsquatting targets).

``data/llm_hallucinations.json`` is built by ``eval/build_hallucinations.py``
from this project's own LLM experiment: every package name a model suggested
that did not exist on PyPI.  Models repeat the same invented names, so these
are exactly the names an attacker would register.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .parser import normalize

DATA_FILE = Path(__file__).parent / "data" / "llm_hallucinations.json"


@dataclass(frozen=True)
class Hallucination:
    name: str
    mentions: int
    models: tuple[str, ...]
    tasks: tuple[str, ...]


@lru_cache(maxsize=4)
def load(path: str | None = None) -> dict[str, Hallucination]:
    """Return {normalized name: Hallucination}; empty if the data file is missing."""
    file = Path(path) if path else DATA_FILE
    if not file.exists():
        return {}
    data = json.loads(file.read_text(encoding="utf-8"))
    return {
        normalize(name): Hallucination(
            name=normalize(name),
            mentions=int(entry.get("mentions", 1)),
            models=tuple(entry.get("models", ())),
            tasks=tuple(entry.get("tasks", ())),
        )
        for name, entry in data.get("names", {}).items()
    }


def lookup(name: str) -> Hallucination | None:
    return load().get(normalize(name))
