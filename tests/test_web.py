import json
import threading
import urllib.error
import urllib.request

import pytest

from supplyguard import web
from supplyguard.parser import parse_requirements_text


def test_parse_requirements_text_ignores_includes_and_comments():
    reqs = parse_requirements_text("# c\n-r other.txt\nrequests>=2 # pin\n-e .\nfoo @ https://x/y.whl\n")
    assert [(r.name, r.line) for r in reqs] == [("requests", 3), ("foo", 5)]


def test_translate_reasons():
    assert web.translate("imitation technique: transposition") == "taklit tekniği: harflerin yeri değişmiş"
    assert "24 kez" in web.translate(
        "known AI hallucination: LLMs suggested this non-existent package 24 time(s)")
    assert web.translate("something new") == "something new"


def test_scan_text_offline_orders_by_risk():
    out = web.scan_text("requests\nreqeusts\ndji-sdk\n", online=False)
    names = [f["name"] for f in out["findings"]]
    assert names[0] == "dji-sdk"            # HIGH first
    assert out["flagged"] == 2
    assert out["findings"][-1]["level"] == "OK"


def test_ask_falls_back_to_recorded_answer(monkeypatch):
    from supplyguard import slopsquat

    def boom(*a, **kw):
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(slopsquat, "ask_llm_raw", boom)
    task = "T.C. kimlik numaralarını doğrula"
    out = web.ask(task, "openai/gpt-oss-120b", "auto", online=False)
    assert out["source"] == "replay"
    assert "URLError" in out["note"]
    assert out["packages"]

    with pytest.raises(LookupError):
        web.ask(task, "openai/gpt-oss-120b", "live", online=False)
    with pytest.raises(LookupError):
        web.ask("no such task", "openai/gpt-oss-120b", "auto", online=False)


def test_ask_live_uses_model_answer(monkeypatch):
    from supplyguard import slopsquat

    monkeypatch.setattr(slopsquat, "ask_llm_raw", lambda *a, **kw: ('["requests", "tckimlik"]', "p"))
    out = web.ask("anything", "m", "live", online=False)
    assert out["source"] == "live"
    assert [p["name"] for p in out["packages"]] == ["requests", "tckimlik"]
    assert out["flagged"] == 1


@pytest.fixture
def server():
    httpd = web.make_server(0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def _post(url, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.load(resp)


def test_http_endpoints(server):
    with urllib.request.urlopen(server + "/", timeout=10) as resp:
        assert b"SupplyGuard" in resp.read()
    with urllib.request.urlopen(server + "/api/info", timeout=10) as resp:
        info = json.load(resp)
    assert info["known_hallucinations"] > 0 and info["tasks"]
    out = _post(server + "/api/scan", {"text": "reqeusts\n", "online": False})
    assert out["findings"][0]["level"] == "MEDIUM"
    with pytest.raises(urllib.error.HTTPError) as exc:
        _post(server + "/api/ask", {"task": "  ", "online": False})
    assert exc.value.code == 400
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(server + "/nope", timeout=10)
    assert exc.value.code == 404
