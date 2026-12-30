"""
Minimal, isolated, self-hosted open-source translation microservice for LLM Guard.

Supported open-source CTranslate2 INT8 model families via `MODEL_FAMILY`:
  - `small100` (DEFAULT — `alirezamsh/small100` / `solavr/small100-ctranslate2-int8`,
    CC-BY-4.0, commercial OK with attribution, ~340 MB disk, 100 languages direct;
    target-language token placed on encoder input)
  - `m2m100` (`facebook/m2m100_418M` CT2 INT8, MIT, commercial OK, 100 languages direct;
    source-language token on encoder input + target-language decoder prefix)

Production security & reliability controls:
  - Holds NO LLM Guard secrets, NO database URL, NO Redis URL, NO LLM API keys, NO tools.
  - Token authentication (`TRANSLATION_AUTH_TOKEN` via Bearer or X-Translation-Token).
  - Bounded request body size (`MAX_REQUEST_BYTES`), input token limit (`MAX_INPUT_TOKENS`),
    bounded concurrency (`MAX_CONCURRENT_REQUESTS`), and per-request inference timeout.
  - Separate `/health` (liveness) and `/ready` (readiness) endpoints, plus `/metrics`.
  - Graceful shutdown draining in-flight inference requests before unloading runtime.
  - Never logs raw user prompts or translated outputs.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
try:
    import resource
except ImportError:  # Windows (e.g., local PC self-hosting or pytest on win32)
    resource = None  # type: ignore[assignment]
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from contextlib import asynccontextmanager
from typing import Any, Deque, Dict, List, Optional, Set

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

logger = logging.getLogger("llm_guard.translator")
if not logger.handlers:
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO").upper())

MODEL_ID = os.getenv("MODEL_ID", "solavr/small100-ctranslate2-int8")
MODEL_FAMILY = os.getenv("MODEL_FAMILY", "small100").strip().lower()
MODEL_DIR = os.getenv("MODEL_DIR", "/models/active")
APP_ENV = os.getenv("APP_ENV", "production").strip().lower()
MAX_REQUEST_BYTES = max(4096, min(1_048_576, int(os.getenv("MAX_REQUEST_BYTES", "65536"))))
MAX_CHARS = max(256, min(65536, int(os.getenv("MAX_TRANSLATE_CHARS", "16384"))))
MAX_INPUT_TOKENS = max(64, min(2048, int(os.getenv("MAX_INPUT_TOKENS", "1024"))))
BEAM_SIZE = max(1, min(5, int(os.getenv("BEAM_SIZE", "3"))))
INTER_THREADS = max(1, min(4, int(os.getenv("CT2_INTER_THREADS", "1"))))
INTRA_THREADS = max(1, min(8, int(os.getenv("CT2_INTRA_THREADS", "2"))))
MAX_CONCURRENT_REQUESTS = max(1, min(16, int(os.getenv("MAX_CONCURRENT_REQUESTS", "4"))))
QUEUE_TIMEOUT_SECONDS = max(0.05, min(10.0, float(os.getenv("QUEUE_TIMEOUT_SECONDS", "1.0"))))
TRANSLATE_TIMEOUT_SECONDS = max(0.5, min(30.0, float(os.getenv("TRANSLATE_TIMEOUT_SECONDS", "8.0"))))
SHUTDOWN_DRAIN_SECONDS = max(0.5, min(30.0, float(os.getenv("SHUTDOWN_DRAIN_SECONDS", "5.0"))))
PRELOAD_MODEL = os.getenv("PRELOAD_MODEL", "true").strip().lower() in ("1", "true", "yes")
REQUIRE_AUTH = os.getenv("REQUIRE_AUTH", "true" if APP_ENV == "production" else "false").strip().lower() in (
    "1",
    "true",
    "yes",
)
TRANSLATION_AUTH_TOKEN = os.getenv("TRANSLATION_AUTH_TOKEN", "").strip()

CC_BY_4_ATTRIBUTION = (
    "SMaLL-100 (alirezamsh/small100, EMNLP 2022) licensed under CC-BY-4.0; "
    "CTranslate2 INT8 conversion by solavr/small100-ctranslate2-int8."
)

if MODEL_FAMILY not in ("small100", "m2m100"):
    raise RuntimeError(
        f"Unsupported MODEL_FAMILY={MODEL_FAMILY!r}. Supported families: 'small100', 'm2m100'. "
        "NLLB-200 uses FLORES-200 codes and requires a dedicated adapter."
    )

# SMaLL-100 / M2M-100 core 100-language ISO codes
M2M_FAMILY_CODES: tuple[str, ...] = (
    "af", "am", "ar", "ast", "az", "ba", "be", "bg", "bn", "br",
    "bs", "ca", "ceb", "cs", "cy", "da", "de", "el", "en", "es",
    "et", "fa", "ff", "fi", "fr", "fy", "ga", "gd", "gl", "gu",
    "ha", "he", "hi", "hr", "ht", "hu", "hy", "id", "ig", "ilo",
    "is", "it", "ja", "jv", "ka", "kk", "km", "kn", "ko", "lb",
    "lg", "ln", "lo", "lt", "lv", "mg", "mk", "ml", "mn", "mr",
    "ms", "my", "ne", "nl", "no", "ns", "oc", "or", "pa", "pl",
    "ps", "pt", "ro", "ru", "sd", "si", "sk", "sl", "so", "sq",
    "sr", "ss", "su", "sv", "sw", "ta", "th", "tl", "tn", "tr",
    "uk", "ur", "uz", "vi", "wo", "xh", "yi", "yo", "zh", "zu",
)

_LANG_ALIASES: Dict[str, str] = {
    "zh-cn": "zh",
    "zh-tw": "zh",
    "zh-hans": "zh",
    "zh-hant": "zh",
    "nb": "no",
    "nn": "no",
    "iw": "he",
    "fil": "tl",
    "pt-br": "pt",
    "pt-pt": "pt",
    "es-419": "es",
    "fr-ca": "fr",
    "en-us": "en",
    "en-gb": "en",
}

_RUNTIME_LOCK = threading.Lock()
_RUNTIME_CACHE: Optional[tuple[Any, Any, Set[str]]] = None
_CONCURRENCY_SEM = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
_INFER_EXECUTOR = ThreadPoolExecutor(max_workers=MAX_CONCURRENT_REQUESTS, thread_name_prefix="ct2-infer")
_STATE_LOCK = threading.Lock()
_SHUTTING_DOWN = False
_ACTIVE_REQUESTS = 0
_METRICS: Dict[str, Any] = {
    "requests_total": 0,
    "requests_succeeded": 0,
    "requests_failed": 0,
    "requests_timed_out": 0,
    "requests_rejected_concurrency": 0,
    "requests_auth_rejected": 0,
    "latencies_ms": deque(maxlen=500),
}


def _record_metric(key: str, latency_ms: Optional[float] = None) -> None:
    with _STATE_LOCK:
        _METRICS[key] = int(_METRICS.get(key, 0)) + 1
        if latency_ms is not None:
            lat_q: Deque[float] = _METRICS["latencies_ms"]
            lat_q.append(round(latency_ms, 3))


def _rss_mb() -> float:
    try:
        with open("/proc/self/statm", "r", encoding="utf-8") as fh:
            pages = int(fh.read().split()[1])
        return round((pages * os.sysconf("SC_PAGE_SIZE")) / (1024 * 1024), 2)
    except Exception:
        if resource is not None:
            usage_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            return round(usage_kb / 1024.0, 2)
        if os.name == "nt":
            try:
                import ctypes
                import ctypes.wintypes as wt

                class _PMC(ctypes.Structure):
                    _fields_ = [
                        ("cb", wt.DWORD),
                        ("PageFaultCount", wt.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t),
                        ("PeakPagefileUsage", ctypes.c_size_t),
                    ]

                pmc = _PMC()
                pmc.cb = ctypes.sizeof(_PMC)
                # Isolated WinDLL avoids mutating global ctypes.windll prototypes
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel32.GetCurrentProcess.restype = wt.HANDLE
                handle = kernel32.GetCurrentProcess()
                get_mem_info = getattr(kernel32, "K32GetProcessMemoryInfo", None)
                if get_mem_info is None:
                    psapi = ctypes.WinDLL("psapi", use_last_error=True)
                    get_mem_info = psapi.GetProcessMemoryInfo
                get_mem_info.argtypes = [wt.HANDLE, ctypes.POINTER(_PMC), wt.DWORD]
                get_mem_info.restype = wt.BOOL
                if get_mem_info(handle, ctypes.byref(pmc), pmc.cb):
                    return round(pmc.WorkingSetSize / (1024.0 * 1024.0), 2)
            except Exception:
                pass
        return 0.0


def _model_files_present() -> tuple[bool, str, str]:
    model_bin = os.path.join(MODEL_DIR, "model.bin")
    sp_path = os.path.join(MODEL_DIR, "sentencepiece.bpe.model")
    return os.path.isfile(model_bin) and os.path.isfile(sp_path), model_bin, sp_path


def _discover_vocab_languages(sp: Any) -> Set[str]:
    """Verify which __lang__ tokens exist in the loaded model/tokenizer vocabulary."""
    vocab_tokens: Set[str] = set()
    for fname in ("shared_vocabulary.json", "source_vocabulary.json", "target_vocabulary.json", "vocabulary.json"):
        fpath = os.path.join(MODEL_DIR, fname)
        if os.path.isfile(fpath):
            try:
                loaded = json.loads(open(fpath, "r", encoding="utf-8").read())
                if isinstance(loaded, list):
                    vocab_tokens.update(str(x) for x in loaded)
                elif isinstance(loaded, dict):
                    vocab_tokens.update(str(k) for k in loaded.keys())
            except Exception:
                pass
    verified: Set[str] = set()
    for code in M2M_FAMILY_CODES:
        tok = f"__{code}__"
        if vocab_tokens:
            if tok in vocab_tokens:
                verified.add(code)
        elif hasattr(sp, "PieceToId"):
            try:
                if int(sp.PieceToId(tok)) >= 0:
                    verified.add(code)
            except Exception:
                pass
    return verified if verified else set(M2M_FAMILY_CODES)


def _load_runtime() -> tuple[Any, Any, Set[str]]:
    """Thread-safe singleton loader so concurrent first requests cannot duplicate Translator instances."""
    global _RUNTIME_CACHE
    if _RUNTIME_CACHE is not None:
        return _RUNTIME_CACHE
    with _RUNTIME_LOCK:
        if _RUNTIME_CACHE is not None:
            return _RUNTIME_CACHE
        import ctranslate2
        import sentencepiece as spm

        present, _, sp_path = _model_files_present()
        if not present:
            raise RuntimeError(f"Model files missing in {MODEL_DIR} (need model.bin and sentencepiece.bpe.model).")
        translator = ctranslate2.Translator(
            MODEL_DIR,
            device="cpu",
            compute_type="int8",
            inter_threads=INTER_THREADS,
            intra_threads=INTRA_THREADS,
        )
        sp = spm.SentencePieceProcessor()
        sp.Load(sp_path)
        verified_langs = _discover_vocab_languages(sp)
        _RUNTIME_CACHE = (translator, sp, verified_langs)
        return _RUNTIME_CACHE


def _auth_misconfigured() -> bool:
    return REQUIRE_AUTH and len(TRANSLATION_AUTH_TOKEN) < 16


def _verify_auth(authorization: Optional[str], x_translation_token: Optional[str]) -> None:
    if not TRANSLATION_AUTH_TOKEN and not REQUIRE_AUTH:
        return
    if _auth_misconfigured():
        raise HTTPException(status_code=503, detail={"error": "auth_not_configured", "message": "Service auth token is not configured."})
    presented = ""
    if authorization and authorization.lower().startswith("bearer "):
        presented = authorization[7:].strip()
    elif x_translation_token:
        presented = x_translation_token.strip()
    if not presented or not hmac.compare_digest(presented.encode("utf-8"), TRANSLATION_AUTH_TOKEN.encode("utf-8")):
        _record_metric("requests_auth_rejected")
        raise HTTPException(status_code=401, detail={"error": "unauthorized", "message": "Invalid or missing translation auth token."})


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _SHUTTING_DOWN, _RUNTIME_CACHE
    if _auth_misconfigured():
        raise RuntimeError("REQUIRE_AUTH is enabled but TRANSLATION_AUTH_TOKEN is missing or shorter than 16 characters.")
    if PRELOAD_MODEL:
        present, _, _ = _model_files_present()
        if present:
            try:
                _load_runtime()
                logger.info("translator_model_preloaded family=%s model=%s", MODEL_FAMILY, MODEL_ID)
            except Exception as exc:
                logger.error("translator_preload_failed family=%s err=%s", MODEL_FAMILY, type(exc).__name__)
    yield
    _SHUTTING_DOWN = True
    deadline = time.monotonic() + SHUTDOWN_DRAIN_SECONDS
    while time.monotonic() < deadline:
        with _STATE_LOCK:
            if _ACTIVE_REQUESTS <= 0:
                break
        time.sleep(0.05)
    _RUNTIME_CACHE = None
    _INFER_EXECUTOR.shutdown(wait=False, cancel_futures=True)
    logger.info("translator_shutdown_complete")


app = FastAPI(
    title="LLM Guard Self-Hosted Translator",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


@app.middleware("http")
async def enforce_request_size_limit(request: Request, call_next):
    cl_raw = request.headers.get("content-length")
    if cl_raw is not None:
        try:
            cl_val = int(cl_raw)
        except ValueError:
            return JSONResponse(status_code=400, content={"error": "invalid_content_length"})
        if cl_val < 0:
            return JSONResponse(status_code=400, content={"error": "invalid_content_length"})
        if cl_val > MAX_REQUEST_BYTES:
            return JSONResponse(status_code=413, content={"error": "payload_too_large"})
    elif request.method in ("POST", "PUT", "PATCH"):
        collected = bytearray()
        async for chunk in request.stream():
            collected.extend(chunk)
            if len(collected) > MAX_REQUEST_BYTES:
                return JSONResponse(status_code=413, content={"error": "payload_too_large"})
        request._body = bytes(collected)  # type: ignore[attr-defined]
    return await call_next(request)


class TranslateRequest(BaseModel):
    q: str = Field(..., min_length=1, max_length=MAX_CHARS)
    source: str = Field(default="auto", max_length=16)
    target: str = Field(default="en", max_length=16)


def _lang_token(code: str) -> str:
    return f"__{code.strip().lower()}__"


def _normalize_lang_code(raw: str) -> str:
    code = (raw or "").strip().lower().replace("_", "-")
    return _LANG_ALIASES.get(code, code)


@app.get("/health")
def health():
    files_ok, _, _ = _model_files_present()
    ready = (not _SHUTTING_DOWN) and files_ok and (not _auth_misconfigured())
    status_code = 200 if ready else 503
    return JSONResponse(
        status_code=status_code,
        content={
            "status": "ok" if ready else ("shutting_down" if _SHUTTING_DOWN else "model_missing"),
            "model_id": MODEL_ID,
            "model_family": MODEL_FAMILY,
            "license": "CC-BY-4.0" if MODEL_FAMILY == "small100" else "MIT",
            "attribution": CC_BY_4_ATTRIBUTION if MODEL_FAMILY == "small100" else "Meta M2M-100 (MIT)",
            "ready": ready,
            "model_loaded": _RUNTIME_CACHE is not None,
        },
    )


@app.get("/ready")
def ready():
    files_ok, _, _ = _model_files_present()
    loaded = _RUNTIME_CACHE is not None
    is_ready = (not _SHUTTING_DOWN) and files_ok and loaded and (not _auth_misconfigured())
    return JSONResponse(
        status_code=200 if is_ready else 503,
        content={
            "status": "ready" if is_ready else "not_ready",
            "checks": {
                "shutting_down": _SHUTTING_DOWN,
                "model_files": "ok" if files_ok else "missing",
                "runtime_loaded": loaded,
                "auth_config": "error" if _auth_misconfigured() else "ok",
            },
            "model_id": MODEL_ID,
            "model_family": MODEL_FAMILY,
        },
    )


@app.get("/metrics")
def metrics(
    authorization: Optional[str] = Header(default=None),
    x_translation_token: Optional[str] = Header(default=None),
):
    _verify_auth(authorization, x_translation_token)
    with _STATE_LOCK:
        lats = sorted(_METRICS["latencies_ms"])
        n = len(lats)
        p50 = lats[int(0.50 * (n - 1))] if n else 0.0
        p95 = lats[int(0.95 * (n - 1))] if n else 0.0
        snap = {
            "requests_total": _METRICS["requests_total"],
            "requests_succeeded": _METRICS["requests_succeeded"],
            "requests_failed": _METRICS["requests_failed"],
            "requests_timed_out": _METRICS["requests_timed_out"],
            "requests_rejected_concurrency": _METRICS["requests_rejected_concurrency"],
            "requests_auth_rejected": _METRICS["requests_auth_rejected"],
            "active_requests": _ACTIVE_REQUESTS,
            "max_concurrent_requests": MAX_CONCURRENT_REQUESTS,
            "p50_latency_ms": p50,
            "p95_latency_ms": p95,
            "rss_mb": _rss_mb(),
            "model_loaded": _RUNTIME_CACHE is not None,
            "shutting_down": _SHUTTING_DOWN,
        }
    return snap


@app.get("/languages")
def languages(
    authorization: Optional[str] = Header(default=None),
    x_translation_token: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    _verify_auth(authorization, x_translation_token)
    verified = _RUNTIME_CACHE[2] if _RUNTIME_CACHE is not None else set(M2M_FAMILY_CODES)
    codes = sorted(verified)
    return {
        "model_id": MODEL_ID,
        "model_family": MODEL_FAMILY,
        "license": "CC-BY-4.0" if MODEL_FAMILY == "small100" else "MIT",
        "languages": [
            {"code": code, "name": code.upper(), "targets": ["en"] if code != "en" else []}
            for code in codes
        ],
    }


def _run_ct2_inference(translator: Any, sp: Any, tokens: List[str], target_prefix: Optional[List[Optional[str]]], max_dec_len: int) -> tuple[str, bool]:
    kwargs: Dict[str, Any] = {
        "beam_size": BEAM_SIZE,
        "max_input_length": MAX_INPUT_TOKENS,
        "max_decoding_length": max_dec_len,
    }
    if target_prefix is not None:
        kwargs["target_prefix"] = [target_prefix]
    results = translator.translate_batch([tokens], **kwargs)
    out_tokens = results[0].hypotheses[0]
    hit_limit = len(out_tokens) >= max_dec_len
    if out_tokens and out_tokens[0].startswith("__") and out_tokens[0].endswith("__"):
        out_tokens = out_tokens[1:]
    translated_text = sp.DecodePieces(out_tokens).strip()
    return translated_text, hit_limit


@app.post("/translate")
def translate(
    body: TranslateRequest,
    authorization: Optional[str] = Header(default=None),
    x_translation_token: Optional[str] = Header(default=None),
) -> Dict[str, str]:
    global _ACTIVE_REQUESTS
    _verify_auth(authorization, x_translation_token)
    if _SHUTTING_DOWN:
        raise HTTPException(status_code=503, detail={"error": "shutting_down", "message": "Translation service is draining."})

    t0 = time.perf_counter()
    _record_metric("requests_total")

    src = _normalize_lang_code(body.source)
    tgt = _normalize_lang_code(body.target)

    # SMaLL-100 conditions ONLY on target language token on encoder input, so Romanized/unspecified
    # source text ("auto", "unknown", "hi-latn", "ar-latn") can be translated without a source token.
    auto_source_allowed = MODEL_FAMILY == "small100"
    auto_sources = {"auto", "unknown", "hi-latn", "ar-latn"}

    if src in auto_sources:
        if not auto_source_allowed:
            _record_metric("requests_failed")
            raise HTTPException(status_code=422, detail="Explicit source language code is required.")
    elif src not in M2M_FAMILY_CODES:
        _record_metric("requests_failed")
        raise HTTPException(status_code=400, detail={"error": "unsupported_language", "message": "Unsupported source language code."})

    if tgt not in M2M_FAMILY_CODES:
        _record_metric("requests_failed")
        raise HTTPException(status_code=400, detail={"error": "unsupported_language", "message": "Unsupported target language code."})

    acquired = _CONCURRENCY_SEM.acquire(timeout=QUEUE_TIMEOUT_SECONDS)
    if not acquired:
        _record_metric("requests_rejected_concurrency")
        raise HTTPException(
            status_code=429,
            detail={"error": "concurrency_limit", "message": "Translation worker pool is saturated."},
            headers={"Retry-After": "1"},
        )

    with _STATE_LOCK:
        _ACTIVE_REQUESTS += 1
    try:
        try:
            translator, sp, verified_langs = _load_runtime()
        except Exception:
            _record_metric("requests_failed")
            raise HTTPException(status_code=503, detail={"error": "model_unavailable", "message": "Translation runtime unavailable."})

        if tgt not in verified_langs or (src not in auto_sources and src not in verified_langs):
            _record_metric("requests_failed")
            raise HTTPException(status_code=400, detail={"error": "unsupported_language", "message": "Language not in loaded vocabulary."})

        src_pieces = sp.EncodeAsPieces(body.q)
        # Reserve 2 tokens for language marker + EOS; reject before CTranslate2 can silently truncate
        if len(src_pieces) + 2 > MAX_INPUT_TOKENS:
            _record_metric("requests_failed")
            raise HTTPException(
                status_code=413,
                detail={"error": "input_too_many_tokens", "message": f"Input exceeds {MAX_INPUT_TOKENS} tokens."},
            )

        if MODEL_FAMILY == "small100":
            tokens = [_lang_token(tgt)] + src_pieces + ["</s>"]
            target_prefix: Optional[List[Optional[str]]] = None
        else:
            tokens = [_lang_token(src)] + src_pieces + ["</s>"]
            target_prefix = [_lang_token(tgt)]

        max_dec_len = min(512, max(64, len(tokens) * 2))
        future = _INFER_EXECUTOR.submit(_run_ct2_inference, translator, sp, tokens, target_prefix, max_dec_len)
        try:
            translated_text, hit_limit = future.result(timeout=TRANSLATE_TIMEOUT_SECONDS)
        except FuturesTimeoutError:
            future.cancel()
            _record_metric("requests_timed_out", (time.perf_counter() - t0) * 1000.0)
            raise HTTPException(status_code=504, detail={"error": "translation_timeout", "message": "Inference timed out."})
        except HTTPException:
            raise
        except Exception:
            _record_metric("requests_failed", (time.perf_counter() - t0) * 1000.0)
            raise HTTPException(status_code=500, detail={"error": "inference_error", "message": "Translation inference failed."})

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        _record_metric("requests_succeeded", elapsed_ms)
        logger.info(
            "translate_ok family=%s source=%s target=%s tokens=%d latency_ms=%.2f finish=%s",
            MODEL_FAMILY,
            src,
            tgt,
            len(src_pieces),
            elapsed_ms,
            "length" if hit_limit else "stop",
        )
        return {
            "translatedText": translated_text,
            "source": src,
            "target": tgt,
            "finish_reason": "length" if hit_limit else "stop",
        }
    finally:
        with _STATE_LOCK:
            _ACTIVE_REQUESTS = max(0, _ACTIVE_REQUESTS - 1)
        _CONCURRENCY_SEM.release()
