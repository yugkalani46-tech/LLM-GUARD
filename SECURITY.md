# Security Policy

## Reporting a Vulnerability
Please report suspected security vulnerabilities privately to the repository owner via GitHub Security Advisories instead of opening a public issue.

Include reproduction steps, affected endpoint/component, and impact. Never include real API keys, passwords, OTPs, JWTs, or user data in a report.

## Security Architecture Highlights
- **Database:** PostgreSQL 16+ only (SQLite is unsupported).
- **Rate Limiting:** Redis 7+ atomic Lua sliding-window counters using Redis server `TIME`; fails closed (`503`) if unreachable; mandatory in production.
- **Authentication:** Argon2id password hashing, HttpOnly cookie-only browser sessions (`SameSite=Lax`, `Secure` in production), double-submit `X-CSRF-Token`, atomic CAS refresh-token rotation with reuse-detection family revocation.
- **Signup & OTP:** Accounts and workspaces are created **only after** successful 6-digit OTP verification (HMAC-SHA256 hashed, 5-min expiry, 5-attempt lockout, 60s resend cooldown, single-use). Sole email provider: Brevo Transactional API v3 (`xkeysib-...`).
- **SSRF Protection:** Public `PinnedSSRFTransport(httpx.BaseTransport)` + `httpcore.ConnectionPool(network_backend=...)` resolves DNS once, blocks loopback/private/link-local/CGNAT/metadata/IPv4-mapped-IPv6/mixed DNS responses, pins TCP sockets directly to the validated numeric IP, preserves TLS SNI/hostname verification, and blocks redirects.
- **Output Enforcement:** Buffers and inspects complete responses (including `stream=True` SSE — **not** raw upstream token streaming — and serialized tool calls). Outputs exceeding `65,536` characters fail closed (`BLOCK`). `REVIEW` fails closed (HTTP `202` without raw model output).
- **Caller-Supplied System/Developer Prompt Trust Boundary:** All caller-supplied `system`/`developer` messages and `system_prompt` fields are inspected and sanitized/reinspected before forwarding to LLM providers.
- **Tool Schema Validation:** Bounded recursive JSON Schema validation enforces depth (`<=6`), property count (`<=50`), serialized size (`<=16KB` per tool / `<=32KB` total), valid types/`required`/`enum`/`additionalProperties`, valid `tool_choice`, and inspects descriptions/schemas before forwarding.
- **CSP:** Per-request 128-bit cryptographic nonce for `script-src`, `style-src`, and `style-src-elem`, explicit `worker-src 'self'`, and **`style-src-attr 'none'`** (zero `'unsafe-inline'` in production; dynamic chart bars converted to SVG presentation attributes and login backdrop moved to CSS).

- **Container Security:** Multi-stage non-root Dockerfiles (UID `10001`). API migrated from Debian `python:3.13-slim` (previously 53 unfixed Debian 13.8 OS HIGH CVEs) to `python:3.13-alpine` (`230MB`, Alpine `3.25.1`) with `apk upgrade --no-cache` and stripped `pip`/`ensurepip`/`setuptools`; Web uses `node:22-alpine` (`832MB`, Alpine `3.25.1`) with stripped `npm`/`npx`/`corepack`/`yarn` and devDeps pruned. Verified **0 CRITICAL, 0 HIGH, 0 FIXABLE** on both images via blocking full-visibility Trivy (`ignore-unfixed: false`, `exit-code: 1`) with JSON reports uploaded (`trivy-reports`).
- **Automated CI Scans:** Immutable SHA-pinned GitHub Actions, Gitleaks secret scanning, `bandit` Python SAST, Semgrep JS/TS SAST (`semgrep/semgrep:1.116.0`), `pip-audit` (runtime + dev), `npm audit` (prod + dev, `--audit-level=high`), blocking full-visibility Trivy gates + JSON report artifacts, CycloneDX SBOM artifacts, automated Docker Compose runtime smoke tests, and OWASP ZAP baseline scans (failing on operational exit `>=3`, missing reports, or High-risk alerts).
- **Account Login Throttling:** Atomic Redis Lua reserve-then-release scripts (`reserve_account_login_attempt` / `release_account_login_attempt`) using Redis server `TIME` prevent concurrent distributed brute-force races across replicas without permanent account lockout; fails closed (`503`) on Redis outage.
- **Secret Redaction Consistency:** Generic high-entropy credential assignments (including JSON-quoted keys) and high-entropy `Bearer` tokens are redacted in `sanitize_text()` and `build_redacted_excerpt()` while preserving key labels and skipping UUIDs; `secrets_detector` findings mask `matched_label`.
- **ML Evaluation Transparency:** Legacy `core_redteam_v1` has 24 exact normalized overlaps with `training_corpus_v1`. Model `2.1.0-ml` is trained on family-grouped `benchmarks/datasets/training_corpus_v2.json` (316 safe EN/ES/FR/DE/HI samples), tuned exclusively on `benchmarks/datasets/validation_eval_v1.json` (36 cases), and evaluated on untouched `benchmarks/datasets/independent_eval_v1.json` (40 cases) with zero exact overlap and zero near-duplicates (`>=0.70` Jaccard). Rollback to `2.0.0-ml`: `git checkout 2794bb7 -- apps/api/engine/model_weights.json apps/web/src/lib/model_weights.json`.

## Known Limitations
- **Streaming:** `stream=True` buffers and inspects the complete upstream response before emitting SSE so zero uninspected chunks can ever leak (it is **not** raw upstream token streaming).
- Automated security scans (OWASP ZAP, Gitleaks, Trivy, `pip-audit`, `npm audit`, `ruff`) do **not** replace an independent professional penetration test.
- Live LLM provider calls and Brevo inbox delivery require valid deployment credentials.
- No automated firewall guarantees 100% protection against novel adaptive prompt injection.
