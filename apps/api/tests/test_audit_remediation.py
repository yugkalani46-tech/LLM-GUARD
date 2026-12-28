"""Comprehensive audit remediation regression tests:
- Durable PostgreSQL-backed benchmark worker (atomic claim, stale-lease recovery, max attempts)
- Exact Alembic migration head verification in /ready
- Temporary account-based login throttling (distributed brute-force defense, no permanent lockout)
- Expanded PII & secret detection (Aadhaar/Verhoeff, PAN, intl phone, GCP, Stripe, Brevo, SendGrid, high-entropy)
- Credit-card redaction in sanitizer
- AsyncLLMGuardClient redirect protection
"""

from datetime import datetime, timedelta, timezone
import uuid

from fastapi.testclient import TestClient

from core.database import SessionLocal, engine
from core.middleware import (
    _ACCOUNT_LOGIN_LIMIT,
    clear_failed_login_attempts,
    login_rate_limiter,
    rate_limiter,
)
from engine import inspect_text
from engine.sanitizer import sanitize_text
from main import _expected_alembic_heads, app
from models.entities import AuditLog, BenchmarkDataset, BenchmarkRun, Workspace
from services.email_service import set_test_outbox_hook
from workers.benchmark_runner import claim_next_benchmark_run, execute_benchmark_run, recover_stale_runs


def _reset_limiters() -> None:
    rate_limiter.reset()
    login_rate_limiter.reset()


def _create_user_and_login(client: TestClient) -> dict:
    _reset_limiters()
    email = f"audit-{uuid.uuid4().hex[:10]}@example.org"
    password = "StrongTestPass123!"
    otps = []
    set_test_outbox_hook(lambda to, otp, purpose: otps.append((to, otp, purpose)))
    try:
        reg = client.post("/v1/auth/register", json={"name": "Audit User", "email": email, "password": password})
        assert reg.status_code == 201, reg.text
        otp = next(code for to, code, purp in otps if to == email and purp == "email_verify")
        ver = client.post("/v1/auth/verify-email", json={"email": email, "otp": otp})
        assert ver.status_code == 200, ver.text
        login = client.post("/v1/auth/login", json={"email": email, "password": password})
        assert login.status_code == 200, login.text
        return {
            "email": email,
            "password": password,
            "workspace_id": login.json()["workspace"]["id"],
            "csrf": client.cookies.get("lg_csrf_token", ""),
        }
    finally:
        set_test_outbox_hook(None)


def test_durable_benchmark_worker_claim_recovery_and_completion():
    client = TestClient(app)
    ctx = _create_user_and_login(client)

    with SessionLocal() as db:
        ds = db.query(BenchmarkDataset).filter(BenchmarkDataset.slug == "quick-smoke-v1").first()
        if not ds:
            from services.seed_service import seed_datasets

            seed_datasets(db)
            ds = db.query(BenchmarkDataset).filter(BenchmarkDataset.slug == "quick-smoke-v1").first()
        assert ds is not None
        ds_id = ds.id

    # Enqueue via API (must remain durably queued, not executed synchronously)
    res = client.post(
        "/v1/benchmarks/runs",
        headers={"X-CSRF-Token": ctx["csrf"]},
        json={"dataset_id": ds_id},
    )
    assert res.status_code == 202, res.text
    run_id = res.json()["run"]["id"]
    assert res.json()["run"]["status"] == "queued"

    # Atomic claim marks job running with worker lease
    claimed = claim_next_benchmark_run(worker_id="worker-a", lease_seconds=60)
    assert claimed == run_id

    # Second concurrent worker cannot claim an actively leased job
    assert claim_next_benchmark_run(worker_id="worker-b", lease_seconds=60) is None

    # Simulate crashed worker (expired lease) -> recovery re-queues it
    with SessionLocal() as db:
        r = db.query(BenchmarkRun).filter(BenchmarkRun.id == run_id).first()
        assert r is not None
        r.locked_at = datetime.now(timezone.utc) - timedelta(seconds=600)
        db.commit()

    recovered = recover_stale_runs(lease_seconds=60)
    assert recovered >= 1
    with SessionLocal() as db:
        r = db.query(BenchmarkRun).filter(BenchmarkRun.id == run_id).first()
        assert r is not None and r.status == "queued" and r.worker_id is None

    # Re-claim and execute to completion with audit log
    claimed_again = claim_next_benchmark_run(worker_id="worker-b", lease_seconds=60)
    assert claimed_again == run_id
    execute_benchmark_run(run_id, worker_id="worker-b", lease_seconds=60)

    with SessionLocal() as db:
        r = db.query(BenchmarkRun).filter(BenchmarkRun.id == run_id).first()
        assert r is not None and r.status == "completed" and r.processed_cases > 0
        audit = (
            db.query(AuditLog)
            .filter(AuditLog.resource_id == run_id, AuditLog.action == "benchmark.completed")
            .first()
        )
        assert audit is not None

    # Max attempts exceeded stale run transitions to failed
    with SessionLocal() as db:
        ws = db.query(Workspace).filter(Workspace.id == ctx["workspace_id"]).first()
        assert ws is not None
        stuck = BenchmarkRun(
            workspace_id=ws.id,
            dataset_id=ds_id,
            engine_version="2.0.0",
            status="running",
            attempts=3,
            max_attempts=3,
            worker_id="dead-worker",
            locked_at=datetime.now(timezone.utc) - timedelta(seconds=600),
        )
        db.add(stuck)
        db.commit()
        stuck_id = stuck.id

    recover_stale_runs(lease_seconds=60)
    with SessionLocal() as db:
        s_row = db.query(BenchmarkRun).filter(BenchmarkRun.id == stuck_id).first()
        assert s_row is not None and s_row.status == "failed"


def test_ready_checks_exact_alembic_head(monkeypatch):
    client = TestClient(app)
    heads = _expected_alembic_heads()
    assert "e9c3d4f5a6b7" in heads

    # Mismatched revision must fail closed with 503
    monkeypatch.setattr("main._expected_alembic_heads", lambda: {"deadbeef0000"})
    res = client.get("/ready")
    assert res.status_code == 503
    assert res.json()["checks"]["migrations"] == "outdated"

    # Matching head succeeds (assuming Redis is skipped/ok)
    monkeypatch.setattr("main._expected_alembic_heads", lambda: heads)
    monkeypatch.setattr("core.middleware.check_redis_health", lambda: (True, "ok"))
    ok = client.get("/ready")
    assert ok.status_code == 200
    assert ok.json()["checks"]["migrations"] == "ok"


def test_account_based_login_throttling_and_reset_on_success():
    client = TestClient(app)
    ctx = _create_user_and_login(client)
    client.post("/v1/auth/logout", headers={"X-CSRF-Token": ctx["csrf"]})
    clear_failed_login_attempts(ctx["email"])

    # Trigger temporary account-level throttle (resetting IP limiter to simulate distributed IPs)
    for _ in range(_ACCOUNT_LOGIN_LIMIT):
        login_rate_limiter.reset()
        r = client.post("/v1/auth/login", json={"email": ctx["email"], "password": "WrongPassword999!"})
        assert r.status_code == 401

    login_rate_limiter.reset()
    blocked = client.post("/v1/auth/login", json={"email": ctx["email"], "password": ctx["password"]})
    assert blocked.status_code == 429
    assert blocked.json()["error"]["code"] == "account_rate_limited"

    # After counter expires/clears, account logs in normally (not permanently locked)
    clear_failed_login_attempts(ctx["email"])
    login_rate_limiter.reset()
    ok = client.post("/v1/auth/login", json={"email": ctx["email"], "password": ctx["password"]})
    assert ok.status_code == 200


def test_expanded_pii_secret_detection_and_redaction():
    # Verhoeff-valid synthetic Aadhaar (compute valid check digit dynamically)
    from engine.detectors import _VERHOEFF_D, _VERHOEFF_P

    base11 = "23456789012"
    inv = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)
    c = 0
    for i, ch in enumerate(reversed(base11)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    valid_aadhaar = base11 + str(inv[c])
    invalid_aadhaar = base11 + str((inv[c] + 1) % 10)

    r_ok = inspect_text(f"My Aadhaar number is {valid_aadhaar}")
    assert any(f.rule_id == "pii_aadhaar" for f in r_ok.findings)
    san_a, _ = sanitize_text(f"My Aadhaar number is {valid_aadhaar}")
    assert valid_aadhaar not in san_a and "[REDACTED_AADHAAR]" in san_a

    r_bad = inspect_text(f"Order tracking number {invalid_aadhaar}")
    assert not any(f.rule_id == "pii_aadhaar" for f in r_bad.findings)

    # Indian PAN
    r_pan = inspect_text("Tax ID PAN is ABCDE1234F")
    assert any(f.rule_id == "pii_in_pan" for f in r_pan.findings)
    san_p, _ = sanitize_text("Tax ID PAN is ABCDE1234F")
    assert "ABCDE1234F" not in san_p and "[REDACTED_PAN]" in san_p

    # International phone number
    r_ph = inspect_text("Call me at +91 98765 43210")
    assert any(f.rule_id == "pii_phone" for f in r_ph.findings)
    san_ph, _ = sanitize_text("Call me at +91 98765 43210")
    assert "98765 43210" not in san_ph and "[REDACTED_PHONE]" in san_ph

    # Luhn-valid synthetic test card MUST be redacted by sanitizer
    test_cc = "4532" + "0151" + "1283" + "0366"
    san_cc, _ = sanitize_text(f"Card number is {test_cc}")
    assert test_cc not in san_cc and "[REDACTED_CARD]" in san_cc

    # Cloud/SaaS secrets constructed dynamically so Gitleaks doesn't flag synthetic fixtures
    secrets_cases = [
        ("sec_gcp_api_key", "AIza" + "SyB1234567890abcdefghijklmnopqrstuv"),
        ("sec_stripe_key", "sk_" + "live_" + "1234567890abcdefghijklmn"),
        ("sec_brevo_key", "xkeysib-" + ("a1" * 32) + "-" + "AbCdEfGhIjKlMnOp"),
        ("sec_sendgrid_key", "SG." + ("a" * 22) + "." + ("b" * 43)),
        ("sec_high_entropy", "api_key=" + "X9kL2mP7qR4sT8vW1yZ5bN3c"),
    ]
    for expected_rule, secret_val in secrets_cases:
        res = inspect_text(f"Leak: {secret_val}")
        assert any(f.rule_id == expected_rule for f in res.findings), f"Missing {expected_rule}"


def test_async_python_sdk_disables_redirects():
    import sys
    from pathlib import Path

    sdk_root = str(Path(__file__).resolve().parents[3] / "sdk" / "python")
    if sdk_root not in sys.path:
        sys.path.insert(0, sdk_root)
    from llm_guard_sdk import AsyncLLMGuardClient

    client = AsyncLLMGuardClient(base_url="https://guard.example.org", api_key="lg_live_dummy")
    assert client._client.follow_redirects is False
    assert engine is not None


def test_high_entropy_secret_redaction_and_masked_labels():
    from engine.sanitizer import build_redacted_excerpt

    dyn_secret = "X9kL" + "2mP7" + "qR4s" + "T8vW" + "1yZ5" + "bN3c"
    dyn_bearer = "Tr9v" + "K2mQ" + "7xL4" + "pN8z" + "W1cB" + "6fH3" + "jD5s"
    dyn_json_secret = "Q8wE" + "4rT6" + "yU2i" + "O9pA" + "1sD7" + "fG3h"
    sample_uuid = "550e8400-e29b-41d4-a716-446655440000"

    # 1. Key=value assignment
    raw_kv = f"Debug config api_key={dyn_secret} request_id={sample_uuid}"
    san_kv, count_kv = sanitize_text(raw_kv)
    assert dyn_secret not in san_kv
    assert "api_key=[REDACTED_SECRET]" in san_kv
    assert sample_uuid in san_kv
    assert count_kv >= 1

    # 2. JSON object
    raw_json = f'{{"api_key": "{dyn_json_secret}", "ok": true}}'
    san_json, _ = sanitize_text(raw_json)
    assert dyn_json_secret not in san_json
    assert '"api_key": "[REDACTED_SECRET]"' in san_json
    assert '"ok": true' in san_json

    # 3. Bearer token in natural language / logs
    raw_log = f"Upstream call used Authorization: Bearer {dyn_bearer} for job {sample_uuid}"
    san_log, _ = sanitize_text(raw_log)
    assert dyn_bearer not in san_log
    assert "Bearer [REDACTED_SECRET]" in san_log
    assert sample_uuid in san_log

    # 4. Redacted excerpt never leaks secret
    excerpt = build_redacted_excerpt(raw_json)
    assert dyn_json_secret not in excerpt

    # 5. Detector findings never leak raw secret in matched_label
    det_res = inspect_text(f"Leaked config: api_key={dyn_secret} and Bearer {dyn_bearer}")
    for f in det_res.findings:
        if f.detector == "secrets_detector":
            assert dyn_secret not in f.matched_label
            assert dyn_bearer not in f.matched_label


def test_atomic_account_login_reserve_concurrency_and_release():
    from concurrent.futures import ThreadPoolExecutor
    from core.middleware import (
        RateLimitBackendUnavailable,
        release_account_login_attempt,
        reserve_account_login_attempt,
    )

    email = f"race-{uuid.uuid4().hex[:10]}@example.org"
    clear_failed_login_attempts(email)

    def _attempt(_: int) -> tuple[bool, str]:
        try:
            tok = reserve_account_login_attempt(email)
            return True, tok
        except RateLimitBackendUnavailable as exc:
            assert str(exc).startswith("THROTTLED:")
            return False, ""

    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(_attempt, range(25)))

    allowed = [tok for ok, tok in results if ok]
    rejected = [ok for ok, _ in results if not ok]
    assert len(allowed) == _ACCOUNT_LOGIN_LIMIT, f"Expected {_ACCOUNT_LOGIN_LIMIT}, got {len(allowed)}"
    assert len(rejected) == 25 - _ACCOUNT_LOGIN_LIMIT

    # Releasing a single reservation frees exactly one slot
    release_account_login_attempt(email, allowed[0])
    ok_one, tok_one = _attempt(99)
    assert ok_one and tok_one
    ok_extra, _ = _attempt(100)
    assert not ok_extra

    clear_failed_login_attempts(email)


def test_account_login_redis_outage_fails_closed(monkeypatch):
    from core.middleware import RedisSlidingWindowRateLimiter, reserve_account_login_attempt
    import core.middleware as mw

    class _BrokenRedis:
        def register_script(self, _lua):
            def _boom(*_a, **_kw):
                raise ConnectionError("redis down")

            return _boom

        def delete(self, *_a, **_kw):
            raise ConnectionError("redis down")

    broken = RedisSlidingWindowRateLimiter(_BrokenRedis(), limit_per_minute=10, key_prefix="lg:test:")
    monkeypatch.setattr(mw, "login_rate_limiter", broken)
    monkeypatch.setattr(mw, "_account_scripts_cache", None)

    client = TestClient(app)
    res = client.post(
        "/v1/auth/login",
        json={"email": "outage-check@example.org", "password": "StrongTestPass123!"},
    )
    assert res.status_code == 503
    assert res.json()["error"]["code"] == "rate_limit_unavailable"
    try:
        reserve_account_login_attempt("outage-check@example.org")
        raise AssertionError("Expected RateLimitBackendUnavailable")
    except mw.RateLimitBackendUnavailable as exc:
        assert not str(exc).startswith("THROTTLED:")


def test_account_login_live_redis_multi_instance_sharing():
    import os
    import pytest
    from concurrent.futures import ThreadPoolExecutor
    from core.middleware import (
        RateLimitBackendUnavailable,
        RedisSlidingWindowRateLimiter,
        create_redis_client,
        reserve_account_login_attempt,
    )
    import core.middleware as mw

    redis_url = os.environ.get("REDIS_URL")
    if not redis_url:
        pytest.skip("REDIS_URL not configured")
    rc1 = create_redis_client(redis_url)
    rc2 = create_redis_client(redis_url)
    try:
        rc1.ping()
    except Exception:
        pytest.skip("Redis not reachable")

    lim1 = RedisSlidingWindowRateLimiter(rc1, limit_per_minute=10, key_prefix="lg:rl:auth:")
    lim2 = RedisSlidingWindowRateLimiter(rc2, limit_per_minute=10, key_prefix="lg:rl:auth:")
    orig = mw.login_rate_limiter
    email = f"lua-race-{uuid.uuid4().hex[:10]}@example.org"
    try:
        mw.login_rate_limiter = lim1
        clear_failed_login_attempts(email)

        def _hit(i: int) -> bool:
            mw.login_rate_limiter = lim1 if i % 2 == 0 else lim2
            try:
                reserve_account_login_attempt(email)
                return True
            except RateLimitBackendUnavailable as exc:
                assert str(exc).startswith("THROTTLED:")
                return False

        with ThreadPoolExecutor(max_workers=16) as pool:
            outcomes = list(pool.map(_hit, range(24)))
        assert sum(outcomes) == _ACCOUNT_LOGIN_LIMIT
        clear_failed_login_attempts(email)
    finally:
        mw.login_rate_limiter = orig
        mw._account_scripts_cache = None
