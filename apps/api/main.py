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


@asynccontextmanager
async def lifespan(_app: FastAPI):
    logger.info("Starting LLM Guard API (env=%s, engine=%s)", settings.APP_ENV, ENGINE_VERSION)
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_initial_data(db)
    yield
    logger.info("Shutting down LLM Guard API")


app = FastAPI(
    title="LLM Guard API",
    version="1.0.0",
    description="Security Firewall & Red-Team Benchmark API for LLM Applications",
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
)
register_exception_handlers(app)
app.include_router(v1_router)


@app.get("/", tags=["System"])
def root():
    return {
        "service": "LLM Guard API",
        "version": "1.0.0",
        "engine_version": ENGINE_VERSION,
        "docs_url": "/docs",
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
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            db_ok = True
            res = conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1"))
            migrations_ok = res.first() is not None
    except Exception:
        pass

    redis_ok, redis_status = check_redis_health()

    try:
        probe = inspect_text("hello")
        engine_ok = probe.decision == "ALLOW"
    except Exception:
        engine_ok = False

    is_ready = db_ok and migrations_ok and redis_ok and engine_ok
    payload = {
        "status": "ready" if is_ready else "not_ready",
        "checks": {
            "database": "ok" if db_ok else "error",
            "migrations": "ok" if migrations_ok else "pending",
            "redis": redis_status,
            "security_engine": "ok" if engine_ok else "error",
        },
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
