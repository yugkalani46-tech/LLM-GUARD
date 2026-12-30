from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from api.v1.router import v1_router
from core.config import get_settings
from core.database import Base, SessionLocal, engine
from core.errors import register_exception_handlers
from core.logging import configure_logging, get_logger, request_id_ctx
from core.middleware import SecurityAndRequestMiddleware
from engine import ENGINE_VERSION
from models.entities import BenchmarkRun
from services.seed_service import seed_initial_data

settings = get_settings()
configure_logging(settings.LOG_LEVEL)
logger = get_logger("llm_guard.main")


def _expected_alembic_heads() -> set[str]:
    from pathlib import Path
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    ini_path = Path(__file__).resolve().parent / "alembic.ini"
    cfg = Config(str(ini_path))
    cfg.set_main_option("script_location", str(ini_path.parent / "migrations"))
    script = ScriptDirectory.from_config(cfg)
    return set(script.get_heads())


@asynccontextmanager
async def lifespan(_app: FastAPI):
    from workers.benchmark_runner import BenchmarkWorkerLoop

    logger.info("Starting LLM Guard API (env=%s, engine=%s)", settings.APP_ENV, ENGINE_VERSION)
    # Alembic is authoritative in production; auto-create schema strictly in dev/test
    if settings.APP_ENV != "production":
        Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_initial_data(db)
    worker = None
    if settings.APP_ENV != "test":
        worker = BenchmarkWorkerLoop(poll_interval_seconds=2.0)
        worker.start()
    yield
    if worker is not None:
        worker.stop(timeout=5.0)
    logger.info("Shutting down LLM Guard API")


_docs_on = settings.api_docs_enabled
app = FastAPI(
    title="LLM Guard API",
    version=settings.APP_VERSION,
    description="Security Firewall & Red-Team Benchmark API for LLM Applications",
    docs_url="/docs" if _docs_on else None,
    redoc_url="/redoc" if _docs_on else None,
    openapi_url="/openapi.json" if _docs_on else None,
    lifespan=lifespan,
)

app.add_middleware(SecurityAndRequestMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-API-Key",
        "X-CSRF-Token",
        "X-Workspace-ID",
        "X-Request-ID",
        "Idempotency-Key",
    ],
    expose_headers=["Content-Disposition"],
)
register_exception_handlers(app)
app.include_router(v1_router)


@app.get("/", tags=["System"])
def root():
    return {
        "service": "LLM Guard API",
        "version": settings.APP_VERSION,
        "app_version": settings.APP_VERSION,
        "engine_version": ENGINE_VERSION,
        "docs_url": "/docs" if settings.api_docs_enabled else None,
        "health_url": "/health",
        "ready_url": "/ready",
        "frontend_url": "http://localhost:3000",
        "request_id": request_id_ctx.get("-"),
    }


@app.get("/health", tags=["System"])
@app.get("/v1/health", tags=["System"])
def health():
    return {
        "status": "ok",
        "app_version": settings.APP_VERSION,
        "engine_version": ENGINE_VERSION,
        "request_id": request_id_ctx.get("-"),
    }


@app.get("/ready", tags=["System"])
@app.get("/v1/ready", tags=["System"])
def ready():
    from fastapi.responses import JSONResponse
    from core.middleware import check_redis_health
    from engine import inspect_text

    db_ok = False
    migrations_ok = False
    engine_ok = False
    migration_status = "pending"
    try:
        expected_heads = _expected_alembic_heads()
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            db_ok = True
            res = conn.execute(text("SELECT version_num FROM alembic_version"))
            current_revs = {row[0] for row in res.fetchall()}
            migrations_ok = bool(current_revs) and current_revs == expected_heads
            migration_status = "ok" if migrations_ok else "outdated"
    except Exception:
        migration_status = "error"

    redis_ok, redis_status = check_redis_health()

    try:
        # Local-only self-check: never make outbound translation calls or burn API quota on /ready probes.
        probe = inspect_text("hello", enable_translation=False)
        engine_ok = probe.decision == "ALLOW"
    except Exception:
        engine_ok = False

    is_ready = db_ok and migrations_ok and redis_ok and engine_ok
    payload = {
        "status": "ready" if is_ready else "not_ready",
        "checks": {
            "database": "ok" if db_ok else "error",
            "migrations": migration_status,
            "redis": redis_status,
            "security_engine": "ok" if engine_ok else "error",
        },
        "app_version": settings.APP_VERSION,
        "engine_version": ENGINE_VERSION,
        "request_id": request_id_ctx.get("-"),
    }
    return JSONResponse(status_code=200 if is_ready else 503, content=payload)


@app.get("/status", tags=["System"])
@app.get("/v1/status", tags=["System"])
def status():
    with SessionLocal() as db:
        last_run = (
            db.query(BenchmarkRun)
            .filter(BenchmarkRun.status == "completed")
            .order_by(BenchmarkRun.completed_at.desc())
            .first()
        )
    return {
        "firewall": "operational",
        "engine": "operational",
        "api": "operational",
        "engine_version": ENGINE_VERSION,
        "provider": settings.LLM_PROVIDER,
        "last_benchmark_at": last_run.completed_at.isoformat() if last_run and last_run.completed_at else None,
        "request_id": request_id_ctx.get("-"),
    }
