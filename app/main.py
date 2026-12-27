from __future__ import annotations

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from redis.exceptions import RedisError

from app.api.v1.api import api_router
from app.api.account import router as account_router
from app.api.web import router as web_router
from app.api.wellknown import router as wellknown_router
from app.api.webhooks import router as webhooks_router
from app.core.config import get_settings
from app.core.exceptions import app_error_handler, redis_error_handler, AppError
from app.core.logging import setup_logging
from app.db.redis import init_redis, close_redis
from app.middleware.request_id import RequestIdMiddleware
from app.middleware.logging import LoggingMiddleware
from app.middleware.tenant import TenantContextMiddleware
from app.middleware.rate_limit import GlobalRateLimitMiddleware
from app.middleware.metrics import MetricsMiddleware

settings = get_settings()
setup_logging(settings)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_redis(settings, app)
    yield
    await close_redis(app)


app = FastAPI(
    title=settings.APP_NAME,
    openapi_url=f"{settings.API_V1_PREFIX}/openapi.json",
    docs_url=f"{settings.API_V1_PREFIX}/docs",
    redoc_url=f"{settings.API_V1_PREFIX}/redoc",
    lifespan=lifespan,
)

app.add_exception_handler(AppError, app_error_handler)
app.add_exception_handler(RedisError, redis_error_handler)

# The last one added runs first. The request log is outside the overall limit, so it shows the wait for Redis and the
# refusals. Metrics are inside it, because they keep an entry for every path asked for.
app.add_middleware(RequestIdMiddleware)

if settings.METRICS_ENABLED:
    app.add_middleware(MetricsMiddleware)

app.add_middleware(GlobalRateLimitMiddleware)
app.add_middleware(LoggingMiddleware)
app.add_middleware(TenantContextMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(account_router)
app.include_router(web_router)
app.include_router(wellknown_router)
app.include_router(webhooks_router)
app.include_router(api_router, prefix=settings.API_V1_PREFIX)
