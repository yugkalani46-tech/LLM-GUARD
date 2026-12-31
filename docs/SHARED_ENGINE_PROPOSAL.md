# Proposal: Single Shared Detection Engine

> **Status:** Proposal only — **awaiting owner approval** before refactoring.

## Problem
Detection logic currently exists in two places:
- **Authoritative backend engine (`apps/api/engine/`)** — Python: NFKC normalization, bounded decoders, cross-lingual/local rules, semantic heuristics, dual-head ML classifier (`2.3.0-ml`), translation-assisted parallel inspection.
- **Dev-only serverless mirror (`apps/web/src/lib/serverlessEngine.ts` + `model_weights.json`)** — TypeScript: kept only for local/non-production preview mode when `BACKEND_INTERNAL_URL` is unset (production already fails closed with HTTP `503`).

Maintaining two engines risks rule drift, inconsistent risk scores, and duplicate maintenance whenever new threat patterns or model weights ship.

## Recommended Options

### Option A — Single FastAPI Engine, Remove TS Duplicate *(Recommended)*
- Delete the duplicate detection logic in `apps/web/src/lib/serverlessEngine.ts` (and duplicate `apps/web/src/lib/model_weights.json`).
- Run `apps/api` directly in local dev (via `docker-compose.yml` or `uvicorn`), keeping `apps/web` as a pure UI + thin security proxy.
- **Pros:** Zero drift, smallest frontend bundle, single test suite, single source of truth for policies, ML weights, and multilingual rules.
- **Cons:** Local dev requires starting the FastAPI process for live Playground analysis.

### Option B — Shared Declarative Rules JSON + Shared Weights Artifact
- Extract rule regexes, severities, and thresholds into `shared/rules_v2.json` consumed by both Python and TypeScript, plus a single `shared/model_weights.json`.
- **Pros:** Keeps standalone JS dev demos working without Python.
- **Cons:** Still requires maintaining two NFKC/decoder/translation runtimes and parity tests.

### Option C — Rust/WASM Core Engine
- Compile a pure-Rust engine to both Python (`PyO3`) and JS/WASM.
- **Pros:** Exact bit-for-bit parity and fastest latency.
- **Cons:** Highest build/CI complexity and adds Rust toolchain requirements.

## Recommendation
Adopt **Option A** once local `docker-compose.yml` is the standard dev path. Please confirm which option you prefer before any files are removed.
