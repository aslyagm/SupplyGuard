import json

from supplyguard import hallucinations
from supplyguard.pypi import PackageInfo
from supplyguard.scoring import assess

POPULAR = ["requests", "numpy", "pandas", "flask"]


def _meta(exists, **kw):
    return lambda name: PackageInfo(name=name, exists=exists, **kw)


def test_bundled_list_contains_experiment_names():
    known = hallucinations.load()
    assert known["dji-sdk"].mentions >= 3
    assert "os" not in known  # stdlib modules are excluded
    assert hallucinations.lookup("DJI_SDK") is not None  # PEP 503 normalized


def test_known_hallucination_is_high_offline():
    f = assess("dji-sdk", POPULAR)
    assert f.level == "HIGH"
    assert f.llm_mentions >= 3
    assert any("known AI hallucination" in r for r in f.reasons)


def test_still_unregistered_hallucination():
    f = assess("tckimlik", POPULAR, _meta(False))
    assert f.level == "HIGH"
    assert any("still not registered" in r for r in f.reasons)


def test_hallucination_registered_later_is_flagged():
    f = assess(
        "tckimlik", POPULAR,
        _meta(True, first_release="2026-11-20T00:00:00+00:00", release_count=1),
    )
    assert f.level == "HIGH"
    assert f.score == 1.0
    assert any("likely slopsquatting" in r for r in f.reasons)


def test_unknown_existing_name_stays_ok():
    f = assess("some-real-niche-lib", POPULAR, _meta(True, release_count=10,
                                                       has_project_url=True, summary="x"))
    assert f.level == "OK"
    assert f.llm_mentions == 0


def test_single_mention_is_medium(tmp_path, monkeypatch):
    data = {"names": {"one-off-name": {"mentions": 1, "models": ["m"], "tasks": ["t"]}}}
    path = tmp_path / "h.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(hallucinations, "DATA_FILE", path)
    hallucinations.load.cache_clear()
    try:
        f = assess("one-off-name", POPULAR)
        assert f.level == "MEDIUM"
    finally:
        hallucinations.load.cache_clear()


def test_missing_data_file_disables_check(tmp_path, monkeypatch):
    monkeypatch.setattr(hallucinations, "DATA_FILE", tmp_path / "nope.json")
    hallucinations.load.cache_clear()
    try:
        assert assess("dji-sdk", POPULAR).level == "OK"
    finally:
        hallucinations.load.cache_clear()
