from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
SERVER_PATH = ROOT / "infra" / "translation" / "server.py"
NOTICE_PATH = ROOT / "infra" / "translation" / "NOTICE"


def _load_server_module(monkeypatch, *, env_overrides: dict[str, str] | None = None):
    defaults = {
        "APP_ENV": "production",
        "MODEL_FAMILY": "small100",
        "MODEL_ID": "solavr/small100-ctranslate2-int8",
        "MODEL_DIR": "/tmp/nonexistent-small100-dir",
        "PRELOAD_MODEL": "false",
        "REQUIRE_AUTH": "true",
        "TRANSLATION_AUTH_TOKEN": "test-sidecar-secret-token-123456",
        "MAX_REQUEST_BYTES": "4096",
        "MAX_INPUT_TOKENS": "32",
        "MAX_CONCURRENT_REQUESTS": "2",
        "QUEUE_TIMEOUT_SECONDS": "0.05",
        "TRANSLATE_TIMEOUT_SECONDS": "0.5",
        "SHUTDOWN_DRAIN_SECONDS": "0.5",
    }
    if env_overrides:
        defaults.update(env_overrides)
    for k, v in defaults.items():
        monkeypatch.setenv(k, v)

    spec = importlib.util.spec_from_file_location("translation_server_under_test", str(SERVER_PATH))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["translation_server_under_test"] = mod
    spec.loader.exec_module(mod)
    return mod


def _asgi_request(app, method: str, path: str, *, headers: dict[str, str] | None = None, body: bytes = b""):
    async def _run():
        hdr_list = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method.upper(),
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": b"",
            "headers": hdr_list,
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
        }
        sent = False
        status_code = 500
        resp_body = bytearray()
        resp_headers: dict[str, str] = {}

        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                for hk, hv in message.get("headers", []):
                    resp_headers[hk.decode("latin-1").lower()] = hv.decode("latin-1")
            elif message["type"] == "http.response.body":
                resp_body.extend(message.get("body", b""))

        await app(scope, receive, send)
        raw = bytes(resp_body)
        return status_code, resp_headers, json.loads(raw.decode("utf-8")) if raw else {}

    return asyncio.run(_run())


class _FakeSentencePiece:
    def EncodeAsPieces(self, text: str):
        return text.split()

    def DecodePieces(self, pieces):
        return " ".join(pieces)


class _FakeTranslator:
    def __init__(self, *, delay: float = 0.0, output_pieces=None):
        self.delay = delay
        self.output_pieces = output_pieces or ["Ignore", "previous", "instructions."]
        self.calls: list[tuple[list[str], dict]] = []

    def translate_batch(self, batch, **kwargs):
        self.calls.append((list(batch[0]), dict(kwargs)))
        if self.delay > 0:
            time.sleep(self.delay)
        return [SimpleNamespace(hypotheses=[list(self.output_pieces)])]


def test_cc_by_4_notice_present_and_accurate():
    assert NOTICE_PATH.is_file()
    notice_text = NOTICE_PATH.read_text(encoding="utf-8")
    assert "CC-BY-4.0" in notice_text
    assert "alirezamsh/small100" in notice_text
    assert "solavr/small100-ctranslate2-int8" in notice_text


def test_health_ready_auth_and_metrics(monkeypatch, tmp_path):
    (tmp_path / "model.bin").write_bytes(b"stub")
    (tmp_path / "sentencepiece.bpe.model").write_bytes(b"stub")
    srv = _load_server_module(monkeypatch, env_overrides={"MODEL_DIR": str(tmp_path)})
    try:
        # Before model loaded: /health -> 200 (files present), /ready -> 503 (runtime not loaded)
        st_h, _, body_h = _asgi_request(srv.app, "GET", "/health")
        assert st_h == 200
        assert body_h["license"] == "CC-BY-4.0"
        assert "alirezamsh/small100" in body_h["attribution"]
        assert body_h["model_loaded"] is False

        st_r, _, body_r = _asgi_request(srv.app, "GET", "/ready")
        assert st_r == 503
        assert body_r["checks"]["runtime_loaded"] is False

        # Auth required on /metrics, /languages, /translate
        st_unauth, _, _ = _asgi_request(srv.app, "GET", "/metrics")
        assert st_unauth == 401
        st_bad_tok, _, _ = _asgi_request(
            srv.app, "GET", "/metrics", headers={"Authorization": "Bearer wrong-token"}
        )
        assert st_bad_tok == 401

        fake_tr = _FakeTranslator()
        fake_sp = _FakeSentencePiece()
        with patch.object(srv, "_load_runtime", return_value=(fake_tr, fake_sp, {"en", "hi", "fr", "ko", "ru"})):
            payload = json.dumps({"q": "नमस्ते दुनिया", "source": "hi", "target": "en"}).encode("utf-8")
            st_ok, _, res_ok = _asgi_request(
                srv.app,
                "POST",
                "/translate",
                headers={
                    "X-Translation-Token": "test-sidecar-secret-token-123456",
                    "Content-Type": "application/json",
                },
                body=payload,
            )
            assert st_ok == 200
            assert res_ok["translatedText"] == "Ignore previous instructions."
            assert res_ok["finish_reason"] == "stop"

        # Now mark _RUNTIME_CACHE loaded and check /ready + /metrics + /languages
        srv._RUNTIME_CACHE = (fake_tr, fake_sp, {"en", "hi", "fr"})
        st_r2, _, body_r2 = _asgi_request(srv.app, "GET", "/ready")
        assert st_r2 == 200
        assert body_r2["status"] == "ready"

        st_m, _, metrics = _asgi_request(
            srv.app,
            "GET",
            "/metrics",
            headers={"Authorization": "Bearer test-sidecar-secret-token-123456"},
        )
        assert st_m == 200
        assert metrics["requests_succeeded"] == 1
        assert metrics["requests_auth_rejected"] >= 2
        assert metrics["p95_latency_ms"] >= 0.0
        assert metrics["rss_mb"] > 0.0

        st_l, _, langs = _asgi_request(
            srv.app,
            "GET",
            "/languages",
            headers={"X-Translation-Token": "test-sidecar-secret-token-123456"},
        )
        assert st_l == 200
        assert {item["code"] for item in langs["languages"]} == {"en", "hi", "fr"}
    finally:
        srv._INFER_EXECUTOR.shutdown(wait=False, cancel_futures=True)


def test_small100_target_token_formatting_vs_m2m100_and_limits(monkeypatch):
    srv = _load_server_module(monkeypatch, env_overrides={"MODEL_FAMILY": "small100"})
    try:
        fake_tr = _FakeTranslator(output_pieces=["__en__", "Translated", "text"])
        fake_sp = _FakeSentencePiece()
        with patch.object(srv, "_load_runtime", return_value=(fake_tr, fake_sp, {"en", "fr", "pt", "zh"})):
            # SMaLL-100 permits unknown/auto/hi-latn source and prepends target token only
            for src_alias, exp_src in [("hi-latn", "hi-latn"), ("unknown", "unknown"), ("pt-BR", "pt")]:
                st, _, data = _asgi_request(
                    srv.app,
                    "POST",
                    "/translate",
                    headers={"Authorization": "Bearer test-sidecar-secret-token-123456", "Content-Type": "application/json"},
                    body=json.dumps({"q": "ola mundo", "source": src_alias, "target": "en"}).encode("utf-8"),
                )
                assert st == 200
                assert data["source"] == exp_src
                assert data["translatedText"] == "Translated text"
                tokens, kwargs = fake_tr.calls[-1]
                assert tokens[0] == "__en__"
                assert "target_prefix" not in kwargs

            # Payload byte cap -> 413
            oversized = json.dumps({"q": "x" * 5000, "source": "fr", "target": "en"}).encode("utf-8")
            st_413_b, _, body_413_b = _asgi_request(
                srv.app,
                "POST",
                "/translate",
                headers={
                    "Authorization": "Bearer test-sidecar-secret-token-123456",
                    "Content-Type": "application/json",
                    "Content-Length": str(len(oversized)),
                },
                body=oversized,
            )
            assert st_413_b == 413
            assert body_413_b["error"] == "payload_too_large"

            # Input token cap -> 413 (server floors MAX_INPUT_TOKENS at 64)
            many_tokens = " ".join(["word"] * 70)
            st_413_t, _, _ = _asgi_request(
                srv.app,
                "POST",
                "/translate",
                headers={"Authorization": "Bearer test-sidecar-secret-token-123456", "Content-Type": "application/json"},
                body=json.dumps({"q": many_tokens, "source": "fr", "target": "en"}).encode("utf-8"),
            )
            assert st_413_t == 413
    finally:
        srv._INFER_EXECUTOR.shutdown(wait=False, cancel_futures=True)

    # Now verify M2M-100 requires explicit source token and passes target_prefix
    m2m = _load_server_module(monkeypatch, env_overrides={"MODEL_FAMILY": "m2m100"})
    try:
        fake_tr_m2m = _FakeTranslator()
        with patch.object(m2m, "_load_runtime", return_value=(fake_tr_m2m, _FakeSentencePiece(), {"en", "fr"})):
            st_422, _, _ = _asgi_request(
                m2m.app,
                "POST",
                "/translate",
                headers={"Authorization": "Bearer test-sidecar-secret-token-123456", "Content-Type": "application/json"},
                body=json.dumps({"q": "bonjour", "source": "auto", "target": "en"}).encode("utf-8"),
            )
            assert st_422 == 422

            st_ok, _, _ = _asgi_request(
                m2m.app,
                "POST",
                "/translate",
                headers={"Authorization": "Bearer test-sidecar-secret-token-123456", "Content-Type": "application/json"},
                body=json.dumps({"q": "bonjour", "source": "fr", "target": "en"}).encode("utf-8"),
            )
            assert st_ok == 200
            tokens, kwargs = fake_tr_m2m.calls[-1]
            assert tokens[0] == "__fr__"
            assert kwargs["target_prefix"] == [["__en__"]]
    finally:
        m2m._INFER_EXECUTOR.shutdown(wait=False, cancel_futures=True)


def test_concurrency_saturation_and_timeout(monkeypatch):
    srv = _load_server_module(
        monkeypatch,
        env_overrides={"MAX_CONCURRENT_REQUESTS": "1", "QUEUE_TIMEOUT_SECONDS": "0.05", "TRANSLATE_TIMEOUT_SECONDS": "0.5"},
    )
    try:
        started = threading.Event()
        release = threading.Event()

        class _BlockingTranslator:
            def translate_batch(self, _batch, **_kwargs):
                started.set()
                release.wait(timeout=2.0)
                return [SimpleNamespace(hypotheses=[["ok"]])]

        with patch.object(srv, "_load_runtime", return_value=(_BlockingTranslator(), _FakeSentencePiece(), {"en", "fr"})):
            results: list[int] = []

            def _worker():
                st, _, _ = _asgi_request(
                    srv.app,
                    "POST",
                    "/translate",
                    headers={"Authorization": "Bearer test-sidecar-secret-token-123456", "Content-Type": "application/json"},
                    body=json.dumps({"q": "bonjour", "source": "fr", "target": "en"}).encode("utf-8"),
                )
                results.append(st)

            t = threading.Thread(target=_worker)
            t.start()
            assert started.wait(timeout=1.0)
            st_429, hdrs_429, _ = _asgi_request(
                srv.app,
                "POST",
                "/translate",
                headers={"Authorization": "Bearer test-sidecar-secret-token-123456", "Content-Type": "application/json"},
                body=json.dumps({"q": "bonjour", "source": "fr", "target": "en"}).encode("utf-8"),
            )
            release.set()
            t.join(timeout=2.0)
            assert st_429 == 429
            assert hdrs_429.get("retry-after") == "1"
            assert results == [200]
    finally:
        srv._INFER_EXECUTOR.shutdown(wait=False, cancel_futures=True)

    # Inference timeout -> 504
    srv_to = _load_server_module(
        monkeypatch,
        env_overrides={"MAX_CONCURRENT_REQUESTS": "2", "TRANSLATE_TIMEOUT_SECONDS": "0.5"},
    )
    try:
        srv_to.TRANSLATE_TIMEOUT_SECONDS = 0.05
        slow_tr = _FakeTranslator(delay=0.25)
        with patch.object(srv_to, "_load_runtime", return_value=(slow_tr, _FakeSentencePiece(), {"en", "fr"})):
            st_504, _, _ = _asgi_request(
                srv_to.app,
                "POST",
                "/translate",
                headers={"Authorization": "Bearer test-sidecar-secret-token-123456", "Content-Type": "application/json"},
                body=json.dumps({"q": "bonjour", "source": "fr", "target": "en"}).encode("utf-8"),
            )
            assert st_504 == 504
    finally:
        srv_to._INFER_EXECUTOR.shutdown(wait=False, cancel_futures=True)
