# Universal Self-Hosted Multilingual Translation Architecture (Zero Paid API Billing)

## 1. Open-Source Engine Comparison

All figures below reflect public model specifications (NOT fabricated runtime benchmarks):

| Engine | Languages | License | Commercial OK? | Approx. Disk (Min/Quant) | Active RAM | Typical CPU Latency | Role in LLM Guard |
|---|---|---|---|---:|---:|---:|---|
| **SMaLL-100 (`ctranslate2-int8`)** | **100** direct many-to-many | **CC-BY-4.0** | **Yes** (attribution) | ~340 MB | ~600–900 MB | sub-second | **Recommended lightweight universal sidecar** |
| **Meta M2M100 (418M)** | **100** direct many-to-many | **MIT** | **Yes** | ~1.2 GB | ~1.6 GB | ~150–400 ms | Permissive MIT fallback |
| **AI4Bharat IndicTrans2 (`dist-200M`)** | **22** scheduled Indian langs + EN | **MIT** | **Yes** | ~1.7 GB | ~1.7–2.0 GB | ~100–300 ms | Optional high-accuracy Indian-language worker |
| **LibreTranslate + Argos Translate** | **~30–40+** core (pivots via EN) | **AGPL-3.0 / MIT** | **Yes** (AGPL-3.0) | 2–14 GB | 2–4+ GB | fast CPU | Great with `--load-only`; full bundle RAM-heavy |
| **Meta NLLB-200 (`dist-600M` CT2 INT8)** | **200** (FLORES-200, low-resource) | **CC-BY-NC-4.0** | **NO (non-commercial only)** | ~620 MB | ~1.2–1.5 GB | ~50–150 ms | **Research/eval only** (blocked in prod unless overridden) |
| **Google MADLAD-400 (3B)** | **400+** (419 audited) | **Apache-2.0** | **Yes** | ~3–12 GB | ~6–16+ GB | heavy CPU | Dedicated high-RAM host / GPU only |

> **License Guardrail:** Setting `TRANSLATION_PROVIDER=nllb200` with `APP_ENV=production` **refuses to start** unless `ALLOW_NONCOMMERCIAL_TRANSLATION_MODEL=true` is explicitly configured, protecting commercial deployments from accidental CC-BY-NC-4.0 violations.

## 2. Railway Trial Budget Reality Check (Verified 2026-12-29)

Live read-only check on workspace `yugkalani46-tech's Projects`:
- **Plan:** Railway **trial / free tier** (no paid plan, no billing card required).
- **Available Credits:** **`$4.49`** (`$0.01` used so far).
- **Decision:** **Do NOT deploy a 1.5–4 GB translation sidecar onto the Railway trial workspace without owner approval.** Keeping `TRANSLATION_PROVIDER=none` on Railway trial preserves the existing `$4.49` credit while local defense-in-depth rules + script detection remain active (`translation_degraded=True` reported honestly). When ready on a self-hosted host or upgraded budget, deploy `docker-compose.translation.yml` privately and set:
  ```env
  TRANSLATION_PROVIDER=small100
  TRANSLATION_API_URL=http://small100:5001
  TRANSLATION_ALLOW_PRIVATE_HOSTS=true
  TRANSLATION_FAILURE_MODE=review
  ```

## 3. Private Networking & SSRF Security Boundary

- `TRANSLATION_ALLOW_PRIVATE_HOSTS=true` permits **ONLY the single exact hostname** configured in server-side `TRANSLATION_API_URL` (e.g., `small100`, `libretranslate`, or `small100.railway.internal`) to resolve to RFC1918 / `.internal` addresses.
- Cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`) remain **ALWAYS blocked**.
- **All LLM provider URLs** (OpenAI, Anthropic, Gemini, custom) and all user-supplied URLs remain strictly public-IP SSRF-pinned.
- The translation sidecar holds **zero** LLM Guard secrets, **zero** database/Redis credentials, **zero** LLM API keys, and **zero** executable tools.

## 4. Dynamic Language Capability Tiers

LLM Guard exposes `GET /v1/multilingual/capabilities` separating **four distinct tiers** (never conflating them):
1. **`detected`**: Local Unicode script / lexical ID implemented (42+ languages across 25+ scripts).
2. **`technically_translatable`**: Live engine advertised a direct or 2-hop pivot route to English.
3. **`translation_quality_validated`**: Live translation fidelity benchmarked empirically.
4. **`security_detection_validated`**: Measured in an independent multilingual security evaluation suite.

## 5. Failure Policy & Original-Text Guarantee

- **Original prompts & safe LLM responses are NEVER replaced** with translated English text.
- **Mixed-language prompts** are split via `detect_language_segments()` (capped at `TRANSLATION_MAX_SEGMENTS=8`) so each non-English segment is translated independently into the untrusted English inspection copy.
- **Negative-result caching:** Unsupported language pairs are cached briefly (`180s`) so engines are never repeatedly hammered.
- **Fail-safe:** Any configured engine failure (`timeout`, `failed`, `unsupported`, `truncated`, `finish_reason="length"`, unexpected exception) **never silently returns `ALLOW`** — `TRANSLATION_FAILURE_MODE=review|block` always takes precedence over workspace `fail_mode="open"`.
