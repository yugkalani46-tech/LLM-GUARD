"""
Minimal, isolated, self-hosted open-source translation microservice.

Supported free/open-source CTranslate2 INT8 model families via `MODEL_FAMILY`:
  - `small100` (DEFAULT — `alirezamsh/small100` / `solavr/small100-ctranslate2-int8`,
    CC-BY-4.0, commercial OK, ~340 MB disk, 100 langs direct; target-lang token on encoder input)
  - `m2m100` (`facebook/m2m100_418M` CT2 INT8, MIT, commercial OK, 100 langs direct;
    source-lang token on encoder input + target-lang decoder prefix)

Security boundaries:
  - Holds NO LLM Guard secrets, NO database URL, NO Redis URL, NO LLM API keys, NO tools.
  - Exposes ONLY `/health`, `/languages`, and `/translate` on private internal network.
  - Thread-safe single runtime initialization (prevents duplicate Translator OOM under 1536m).
  - Explicit input-token limit check (never silently truncates via CTranslate2 defaults).
  - Reports decoder `max_decoding_length` hits as `finish_reason="length"` so API applies truncation policy.
  - Non-2xx `/health` response when model files are missing or incomplete.
"""

from __future__ import annotations

import os
import threading
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

MODEL_ID = os.getenv("MODEL_ID", "solavr/small100-ctranslate2-int8")
MODEL_FAMILY = os.getenv("MODEL_FAMILY", "small100").strip().lower()
MODEL_DIR = os.getenv("MODEL_DIR", "/models/active")
MAX_CHARS = int(os.getenv("MAX_TRANSLATE_CHARS", "16384"))
MAX_INPUT_TOKENS = int(os.getenv("MAX_INPUT_TOKENS", "1024"))
BEAM_SIZE = max(1, min(5, int(os.getenv("BEAM_SIZE", "3"))))
INTER_THREADS = max(1, min(4, int(os.getenv("CT2_INTER_THREADS", "1"))))
INTRA_THREADS = max(1, min(8, int(os.getenv("CT2_INTRA_THREADS", "2"))))

if MODEL_FAMILY not in ("small100", "m2m100"):
    raise RuntimeError(
        f"Unsupported MODEL_FAMILY={MODEL_FAMILY!r}. Supported families: 'small100', 'm2m100'. "
        "NLLB-200 uses FLORES-200 codes and requires a dedicated adapter."
    )

# SMaLL-100 / M2M-100 core 100-language ISO codes advertised dynamically by /languages
M2M_FAMILY_CODES = [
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
]

app = FastAPI(title="LLM Guard Self-Hosted Translator", docs_url=None, redoc_url=None, openapi_url=None)

_RUNTIME_LOCK = threading.Lock()
_RUNTIME_CACHE: Optional[tuple[Any, Any]] = None


class TranslateRequest(BaseModel):
    q: str = Field(..., min_length=1, max_length=MAX_CHARS)
    source: str = Field(default="auto", max_length=16)
    target: str = Field(default="en", max_length=16)


def _model_files_present() -> tuple[bool, str, str]:
    model_bin = os.path.join(MODEL_DIR, "model.bin")
    sp_path = os.path.join(MODEL_DIR, "sentencepiece.bpe.model")
    return os.path.isfile(model_bin) and os.path.isfile(sp_path), model_bin, sp_path


def _load_runtime():
    """Thread-safe singleton loader so concurrent first requests cannot duplicate Translator instances."""
    global _RUNTIME_CACHE
    if _RUNTIME_CACHE is not None:
        return _RUNTIME_CACHE
    with _RUNTIME_LOCK:
        if _RUNTIME_CACHE is not None:
            return _RUNTIME_CACHE
        import ctranslate2
        import sentencepiece as spm

        present, model_bin, sp_path = _model_files_present()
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
        _RUNTIME_CACHE = (translator, sp)
        return _RUNTIME_CACHE


def _lang_token(code: str) -> str:
    return f"__{code.strip().lower()}__"


@app.get("/health")
def health():
    ready, _, _ = _model_files_present()
    status_code = 200 if ready else 503
    return JSONResponse(
        status_code=status_code,
        content={
            "status": "ok" if ready else "model_missing",
            "model_id": MODEL_ID,
            "model_family": MODEL_FAMILY,
            "ready": ready,
        },
    )


@app.get("/languages")
def languages() -> Dict[str, List[Dict[str, Any]]]:
    return {
        "languages": [
            {"code": code, "name": code.upper(), "targets": ["en"] if code != "en" else []}
            for code in M2M_FAMILY_CODES
        ]
    }


@app.post("/translate")
def translate(body: TranslateRequest) -> Dict[str, str]:
    src = body.source.strip().lower()
    tgt = body.target.strip().lower()
    if src == "auto" or src == "unknown":
        raise HTTPException(status_code=422, detail="Explicit source language code is required.")
    if src not in M2M_FAMILY_CODES or tgt not in M2M_FAMILY_CODES:
        raise HTTPException(status_code=400, detail={"error": "unsupported_language", "message": "Unsupported language code."})

    translator, sp = _load_runtime()
    src_pieces = sp.EncodeAsPieces(body.q)
    # Reserve 2 tokens for language marker + EOS; reject before CTranslate2 can silently truncate
    if len(src_pieces) + 2 > MAX_INPUT_TOKENS:
        raise HTTPException(
            status_code=413,
            detail={"error": "input_too_many_tokens", "message": f"Input exceeds {MAX_INPUT_TOKENS} tokens."},
        )

    if MODEL_FAMILY == "small100":
        # SMaLL-100 places target-language token on the encoder input without a decoder target_prefix
        tokens = [_lang_token(tgt)] + src_pieces + ["</s>"]
        target_prefix: Optional[List[Optional[str]]] = None
    else:
        # M2M-100 places source-language token on encoder input and forces target prefix on decoder
        tokens = [_lang_token(src)] + src_pieces + ["</s>"]
        target_prefix = [_lang_token(tgt)]

    max_dec_len = min(512, max(64, len(tokens) * 2))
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
    return {
        "translatedText": translated_text,
        "source": src,
        "target": tgt,
        "finish_reason": "length" if hit_limit else "stop",
    }
