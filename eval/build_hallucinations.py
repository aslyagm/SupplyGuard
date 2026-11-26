"""Build supplyguard/data/llm_hallucinations.json from raw LLM experiment runs.

Every name that an LLM suggested in ``eval/results/llm_*.jsonl`` and that did
not exist on PyPI when it was verified becomes a known hallucination.  The
scanner uses the list offline: a dependency on one of these names was almost
certainly copied from an AI assistant, and if the name appears on PyPI later,
someone registered it after the models started recommending it.

Standard-library module names (``os``, ``tracemalloc`` ...) are excluded: they
are not on PyPI, but installing them is a harmless mistake, not a slopsquat.

    python eval/build_hallucinations.py
    python eval/build_hallucinations.py eval/results/llm_*.jsonl --out other.json
"""

from __future__ import annotations

import argparse
import glob
import json
import sys
from collections import defaultdict
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "eval"))

from analyze_llm import read_records, verify_names  # noqa: E402
from supplyguard.parser import normalize  # noqa: E402

DEFAULT_OUT = ROOT / "supplyguard" / "data" / "llm_hallucinations.json"
STDLIB = {normalize(n) for n in sys.stdlib_module_names}


def build(paths: list[str]) -> dict:
    records = [r for r in read_records(paths) if not r.get("error")]
    per_call = [
        (r, sorted({normalize(n) for n in r.get("suggested", [])})) for r in records
    ]
    status = verify_names({n for _, names in per_call for n in names}, lookup=True)
    unknown = sorted(n for n, s in status.items() if s == "unknown")
    if unknown:
        raise SystemExit(
            f"PyPI lookup failed for {len(unknown)} name(s), e.g. {unknown[:5]}; "
            "rerun when online so the list is not silently incomplete"
        )

    missing = {n for n, s in status.items() if s == "missing"} - STDLIB
    mentions: dict[str, int] = defaultdict(int)
    models: dict[str, set[str]] = defaultdict(set)
    tasks: dict[str, set[str]] = defaultdict(set)
    for record, names in per_call:
        for name in names:
            if name in missing:
                mentions[name] += 1
                models[name].add(record["model"])
                tasks[name].add(record["task"])

    entries = {
        name: {
            "mentions": mentions[name],
            "models": sorted(models[name]),
            "tasks": sorted(tasks[name])[:3],
        }
        for name in sorted(missing, key=lambda n: (-mentions[n], n))
    }
    return {
        "description": "Package names suggested by LLMs that did not exist on PyPI",
        "generated": date.today().isoformat(),
        "calls": len(records),
        "models": sorted({r["model"] for r in records}),
        "names": entries,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("jsonl", nargs="*", help="raw runs (default: eval/results/llm_*.jsonl)")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    args = ap.parse_args()
    paths = args.jsonl or sorted(glob.glob(str(ROOT / "eval" / "results" / "llm_*.jsonl")))
    if not paths:
        raise SystemExit("no JSONL runs found; run `supplyguard slopcheck --out ...` first")
    data = build(paths)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"{len(data['names'])} known hallucinations from {data['calls']} calls -> {out}")

    replay = build_replay(paths)
    replay_out = out.with_name("demo_replay.json")
    replay_out.write_text(json.dumps(replay, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(replay['tasks'])} tasks of recorded answers -> {replay_out}")


def build_replay(paths: list[str]) -> dict:
    """Recorded plain-prompt answers per task and model, for the web UI's offline mode.

    All recorded answers are kept (not only the ones with hallucinations), so a
    replayed answer is a fair sample of what the model really said.
    """
    tasks: dict[str, dict[str, list[list[str]]]] = defaultdict(lambda: defaultdict(list))
    for r in read_records(paths):
        if r.get("error") or r.get("prompt_variant") != "plain":
            continue
        tasks[r["task"]][r["model"]].append(r["suggested"])
    return {
        "description": "Recorded LLM answers (plain prompt) from the SupplyGuard experiment",
        "tasks": {t: dict(m) for t, m in sorted(tasks.items())},
    }


if __name__ == "__main__":
    main()
