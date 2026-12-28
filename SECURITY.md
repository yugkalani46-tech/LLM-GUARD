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
- **CSP:** Per-request 128-bit cryptographic nonce for `script-src`, `style-src`, and `style-src-elem`, with **`style-src-attr 'none'`** (zero `'unsafe-inline'` in production; dynamic chart bars converted to SVG presentation attributes and login backdrop moved to CSS).

- **Container Security:** Multi-stage non-root Dockerfiles (UID `10001`). Runtime images strip unused build-time package managers (`pip`/`ensurepip` in API; `npm`/`npx`/`corepack`/`yarn` + devDeps in Web) and apply OS security upgrades. Verified **0 HIGH, 0 CRITICAL** vulnerabilities on both images via Trivy (`exit-code: 1` enforced in CI).
- **Automated CI Scans:** Immutable SHA-pinned GitHub Actions, Gitleaks secret scanning, `bandit` Python SAST, `pip-audit`, `npm audit --omit=dev --audit-level=high`, Trivy fixable gate (`CRITICAL,HIGH`, `exit-code: 1`) plus full unfixed visibility (`ignore-unfixed: false`), and CycloneDX SBOM artifact uploads.
- **ML Evaluation Transparency:** Legacy `core_redteam_v1` has 24 exact normalized overlaps with `training_corpus_v1`; independent holdout metrics are measured separately on zero-overlap `benchmarks/datasets/independent_eval_v1.json` (saved in `benchmarks/eval_results_v2.json`).

## Known Limitations
- **Streaming:** `stream=True` buffers and inspects the complete upstream response before emitting SSE so zero uninspected chunks can ever leak (it is **not** raw upstream token streaming).
- Automated security scans (OWASP ZAP, Gitleaks, Trivy, `pip-audit`, `npm audit`, `ruff`) do **not** replace an independent professional penetration test.
- Live LLM provider calls and Brevo inbox delivery require valid deployment credentials.
- No automated firewall guarantees 100% protection against novel adaptive prompt injection.
