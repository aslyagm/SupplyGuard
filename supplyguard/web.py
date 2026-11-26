"""Local demo web UI: ``supplyguard serve``.

Standard library only.  The server binds to 127.0.0.1, so nothing is exposed
to the network.  Two actions:

* ``POST /api/scan``  - scan pasted requirements.txt text
* ``POST /api/ask``   - ask an LLM for packages, then check every suggestion.
  When the live call fails (no key, no network, rate limit, slow answer) the
  server falls back to an answer recorded during the experiment and says so.
"""

from __future__ import annotations

import json
import os
import random
import re
import threading
import time
import webbrowser
from dataclasses import dataclass
from functools import lru_cache
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__, hallucinations, pypi
from .parser import normalize, parse_requirements_text
from .popular import load_popular
from .scoring import Finding, assess

WEB_DIR = Path(__file__).parent / "web"
REPLAY_FILE = Path(__file__).parent / "data" / "demo_replay.json"
DEFAULT_PORT = 8420
LIVE_TIMEOUT = 12.0
METADATA_TIMEOUT = 4.0
MAX_BODY = 64 * 1024
MAX_PACKAGES = 200

DEMO_MODELS = ["openai/gpt-oss-120b", "qwen/qwen3.8-27b"]
DEMO_TASKS = [
    "T.C. kimlik numaralarını doğrula",
    "Parse and validate IBAN numbers",
    "Python ile DJI dronu kontrol et",
    "Scrape product prices from a website",
]
DEMO_REQUIREMENTS = """\
# Demo: gerçek paketler ve taklitleri
requests>=2.31
numpy
reqeusts
pandas
rnatplotlib
colorma
flask
py-yaml
"""

_TYPO_TR = {
    "delimiter": "ayraç oyunu (- / _)",
    "keyboard": "klavyede komşu tuş",
    "homoglyph": "görsel benzerlik (homoglif)",
    "transposition": "harflerin yeri değişmiş",
    "omission": "eksik harf",
    "insertion": "fazla harf",
    "affix": "ön/son ek eklenmiş",
    "substitution": "harf değişimi",
}
_REASON_TR: list[tuple[re.Pattern[str], object]] = [
    (re.compile(r"^'(.+)' is (\d+) edit\(s\) away from popular package '(.+)'$"),
     lambda m: f"popüler '{m[3]}' paketine {m[2]} düzenleme uzaklıkta"),
    (re.compile(r"^imitation technique: (.+)$"),
     lambda m: f"taklit tekniği: {_TYPO_TR.get(m[1], m[1])}"),
    (re.compile(r"^known AI hallucination: LLMs suggested this non-existent package (\d+) time\(s\)$"),
     lambda m: f"bilinen yapay zekâ uydurması: modeller bu var olmayan paketi {m[1]} kez önerdi"),
    (re.compile(r"^predictable slopsquatting target, suggested by: (.+)$"),
     lambda m: f"tahmin edilebilir slopsquatting hedefi (öneren: {m[1]})"),
    (re.compile(r"^still not registered on PyPI"),
     lambda m: "hâlâ PyPI'da kayıtlı değil: bu ismi herkes kapabilir"),
    (re.compile(r"^now registered on PyPI although"),
     lambda m: "önerildiğinde yoktu, şimdi PyPI'da kayıtlı: muhtemel slopsquatting"),
    (re.compile(r"^not on PyPI: install will fail"),
     lambda m: "PyPI'da yok: kurulum başarısız olur ama isim boşta"),
    (re.compile(r"^not found on PyPI"),
     lambda m: "PyPI'da yok: bu isim kayıtlı değil"),
    (re.compile(r"^first released only (\d+) days ago$"),
     lambda m: f"ilk sürüm yalnızca {m[1]} gün önce"),
    (re.compile(r"^only (\d+) release\(s\)$"), lambda m: f"yalnızca {m[1]} sürüm"),
    (re.compile(r"^no homepage or repository link$"), lambda m: "ana sayfa veya repo bağlantısı yok"),
    (re.compile(r"^empty description$"), lambda m: "açıklama boş"),
    (re.compile(r"^PyPI metadata unavailable$"), lambda m: "PyPI'a ulaşılamadı"),
]


def translate(reason: str) -> str:
    for pattern, fmt in _REASON_TR:
        m = pattern.match(reason)
        if m:
            return fmt(m)  # type: ignore[operator]
    return reason


@lru_cache(maxsize=1)
def _popular():
    return load_popular()


@lru_cache(maxsize=1)
def _replay() -> dict:
    if not REPLAY_FILE.exists():
        return {}
    return json.loads(REPLAY_FILE.read_text(encoding="utf-8")).get("tasks", {})


def _metadata(online: bool):
    if not online:
        return None
    return lambda name: pypi.fetch(name, timeout=METADATA_TIMEOUT)


def _finding_json(f: Finding, line: int | None = None) -> dict:
    return {
        "name": f.name,
        "level": f.level,
        "score": f.score,
        "target": f.target,
        "line": line,
        "llm_mentions": f.llm_mentions,
        "reasons": [translate(r) for r in f.reasons],
        "warnings": [translate(w) for w in f.warnings],
    }


def scan_text(text: str, online: bool) -> dict:
    reqs = parse_requirements_text(text)[:MAX_PACKAGES]
    meta = _metadata(online)
    findings = []
    for req in reqs:
        findings.append(_finding_json(assess(req.name, _popular(), meta), req.line))
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "OK": 3}
    findings.sort(key=lambda f: (order[f["level"]], -f["score"], f["name"]))
    return {"findings": findings, "count": len(findings),
            "flagged": sum(1 for f in findings if f["level"] != "OK")}


@dataclass
class Answer:
    names: list[str]
    source: str          # "live" or "replay"
    model: str
    elapsed: float
    note: str = ""


def _replay_answer(task: str, model: str, note: str) -> Answer | None:
    recorded = _replay().get(task, {})
    answers = recorded.get(model) or next(iter(recorded.values()), None)
    if not answers:
        return None
    used = model if recorded.get(model) else next(iter(recorded))
    return Answer(names=random.choice(answers), source="replay", model=used,
                  elapsed=0.0, note=note)


def get_answer(task: str, model: str, mode: str) -> Answer:
    from .slopsquat import ask_llm_raw, extract_names

    if mode == "replay":
        answer = _replay_answer(task, model, "kayıtlı yanıt seçildi")
        if answer is None:
            raise LookupError("Bu görev için kayıtlı yanıt yok; canlı modu deneyin.")
        return answer

    started = time.perf_counter()
    try:
        content, _ = ask_llm_raw(task, model=model, timeout=LIVE_TIMEOUT)
        return Answer(names=extract_names(content), source="live", model=model,
                      elapsed=round(time.perf_counter() - started, 2))
    except Exception as exc:  # fall back to a recorded answer in "auto" mode
        reason = f"canlı çağrı başarısız ({type(exc).__name__})"
        if mode == "auto":
            answer = _replay_answer(task, model, reason)
            if answer is not None:
                return answer
        raise LookupError(f"{reason}; bu görev için kayıtlı yanıt da yok.") from exc


def ask(task: str, model: str, mode: str, online: bool) -> dict:
    answer = get_answer(task, model, mode)
    meta = _metadata(online)
    packages = []
    for name in answer.names[:MAX_PACKAGES]:
        f = assess(name, _popular(), meta)
        item = _finding_json(f)
        info = meta(name) if meta else None
        item["exists"] = None if info is None else info.exists
        packages.append(item)
    return {
        "task": task,
        "model": answer.model,
        "source": answer.source,
        "elapsed": answer.elapsed,
        "note": answer.note,
        "packages": packages,
        "flagged": sum(1 for p in packages if p["level"] != "OK" or p["exists"] is False),
    }


def info() -> dict:
    known = hallucinations.load()
    return {
        "version": __version__,
        "has_key": bool(os.environ.get("GROQ_API_KEY")),
        "models": DEMO_MODELS,
        "tasks": DEMO_TASKS,
        "replay_tasks": sorted(_replay()),
        "requirements": DEMO_REQUIREMENTS,
        "known_hallucinations": len(known),
        "popular": len(_popular()),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = f"SupplyGuard/{__version__}"

    def log_message(self, fmt: str, *args) -> None:  # keep the console quiet
        pass

    def _send(self, status: int, body: bytes, ctype: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, data: dict) -> None:
        self._send(status, json.dumps(data, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def do_GET(self) -> None:
        if self.path in ("/", "/index.html"):
            body = (WEB_DIR / "index.html").read_bytes()
            self._send(HTTPStatus.OK, body, "text/html; charset=utf-8")
        elif self.path == "/api/info":
            self._json(HTTPStatus.OK, info())
        else:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            self._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "istek çok büyük"})
            return
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
            online = bool(data.get("online", True))
            if self.path == "/api/scan":
                self._json(HTTPStatus.OK, scan_text(str(data.get("text", "")), online))
            elif self.path == "/api/ask":
                task = str(data.get("task", "")).strip()[:300]
                if not task:
                    raise ValueError("Görev boş olamaz.")
                model = str(data.get("model") or DEMO_MODELS[0])
                mode = str(data.get("mode", "auto"))
                if mode not in ("auto", "live", "replay"):
                    raise ValueError("Geçersiz mod.")
                self._json(HTTPStatus.OK, ask(task, model, mode, online))
            else:
                self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
        except (ValueError, LookupError) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})


def make_server(port: int = DEFAULT_PORT) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def serve(port: int = DEFAULT_PORT, open_browser: bool = True) -> None:
    httpd = make_server(port)
    url = f"http://127.0.0.1:{httpd.server_address[1]}/"
    print(f"SupplyGuard demo: {url}  (Ctrl+C ile durdur)")
    if not os.environ.get("GROQ_API_KEY"):
        print("note: GROQ_API_KEY yok; 'Yapay zekâya sor' kayıtlı yanıtları kullanacak.")
    if open_browser:
        threading.Timer(0.5, webbrowser.open, args=(url,)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


__all__ = ["serve", "make_server", "scan_text", "ask", "translate", "normalize"]
