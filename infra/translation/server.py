"""
Minimal, isolated, self-hosted open-source translation microservice.

Supported free/open-source CTranslate2 models via `MODEL_ID` env var:
  - `solavr/small100-ctranslate2-int8`  (DEFAULT — CC-BY-4.0, commercial OK, ~340 MB, 100 langs direct)
  - `m2m100` compatible CT2 INT8 export (MIT, commercial OK, 100 langs direct)
  - `nllb-200-distilled-600M` CT2 INT8  (CC-BY-NC-4.0 — NON-COMMERCIAL RESEARCH ONLY)

Security boundaries:
  - Holds NO LLM Guard secrets, NO database URL, NO Redis URL, NO LLM API keys, NO tools.
  - Exposes ONLY `/health`, `/languages`, and `/translate` on private internal network.
  - Strict request-length bound (`MAX_CHARS = 16384`) and non-root execution.
"""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

MODEL_ID = os.getenv("MODEL_ID", "solavr/small100-ctranslate2-int8")
MODEL_DIR = os.getenv("MODEL_DIR", "/models/active")
MAX_CHARS = int(os.getenv("MAX_TRANSLATE_CHARS", "16384"))
BEAM_SIZE = max(1, min(5, int(os.getenv("BEAM_SIZE", "3"))))
INTER_THREADS = max(1, min(4, int(os.getenv("CT2_INTER_THREADS", "1"))))
INTRA_THREADS = max(1, min(8, int(os.getenv("CT2_INTRA_THREADS", "2"))))

# SMaLL-100 / M2M-100 core 100-language ISO codes advertised dynamically by /languages
SMALL100_CODES = [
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


class TranslateRequest(BaseModel):
    q: str = Field(..., min_length=1, max_length=MAX_CHARS)
    source: str = Field(default="auto", max_length=16)
    target: str = Field(default="en", max_length=16)


@lru_cache
def _load_runtime():
    import ctranslate2
    import sentencepiece as spm

    model_bin = os.path.join(MODEL_DIR, "model.bin")
    sp_path = os.path.join(MODEL_DIR, "sentencepiece.bpe.model")
    if not os.path.isfile(model_bin) or not os.path.isfile(sp_path):
        raise RuntimeError(f"Model files missing in {MODEL_DIR}. Mount or pre-download {MODEL_ID}.")
    translator = ctranslate2.Translator(
        MODEL_DIR,
        device="cpu",
        compute_type="int8",
        inter_threads=INTER_THREADS,
        intra_threads=INTRA_THREADS,
    )
    sp = spm.SentencePieceProcessor()
    sp.Load(sp_path)
    return translator, sp


def _lang_token(code: str) -> str:
    return f"__{code.strip().lower()}__"


@app.get("/health")
def health() -> Dict[str, Any]:
    ready = os.path.isfile(os.path.join(MODEL_DIR, "model.bin"))
    return {"status": "ok" if ready else "model_missing", "model_id": MODEL_ID, "ready": ready}


@app.get("/languages")
def languages() -> Dict[str, List[Dict[str, Any]]]:
    return {
        "languages": [
            {"code": code, "name": code.upper(), "targets": ["en"] if code != "en" else []}
            for code in SMALL100_CODES
        ]
    }


@app.post("/translate")
def translate(body: TranslateRequest) -> Dict[str, str]:
    src = body.source.strip().lower()
    tgt = body.target.strip().lower()
    if src == "auto" or src == "unknown":
        raise HTTPException(status_code=422, detail="Explicit source language code is required for SMaLL-100.")
    if src not in SMALL100_CODES or tgt not in SMALL100_CODES:
        raise HTTPException(status_code=400, detail="Unsupported language code.")

    translator, sp = _load_runtime()
    tokens = [_lang_token(src)] + sp.EncodeAsPieces(body.q) + ["</s>"]
    target_prefix: Optional[List[str]] = [_lang_token(tgt)]
    results = translator.translate_batch(
        [tokens],
        target_prefix=[target_prefix],
        beam_size=BEAM_SIZE,
        max_decoding_length=min(512, max(64, len(tokens) * 2)),
    )
    out_tokens = results[0].hypotheses[0]
    if out_tokens and out_tokens[0].startswith("__") and out_tokens[0].endswith("__"):
        out_tokens = out_tokens[1:]
    translated_text = sp.DecodePieces(out_tokens).strip()
    return {"translatedText": translated_text, "source": src, "target": tgt}
