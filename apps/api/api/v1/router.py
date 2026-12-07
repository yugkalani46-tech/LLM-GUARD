from fastapi import APIRouter

from api.v1.analytics import router as analytics_router
from api.v1.auth import router as auth_router
from api.v1.benchmarks import router as benchmarks_router
from api.v1.events import router as events_router
from api.v1.inspect import router as inspect_router
from api.v1.policies import router as policies_router
from api.v1.settings import router as settings_router

v1_router = APIRouter(prefix="/v1")
v1_router.include_router(auth_router)
v1_router.include_router(inspect_router)
v1_router.include_router(policies_router)
v1_router.include_router(events_router)
v1_router.include_router(analytics_router)
v1_router.include_router(benchmarks_router)
v1_router.include_router(settings_router)
