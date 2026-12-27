from __future__ import annotations

import logging

from redis.exceptions import RedisError
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from app.core.config import get_settings
from app.core.exceptions import RateLimitError, app_error_handler
from app.services.rate_limit_service import InMemoryRateLimiter, client_address, limit_by_address

logger = logging.getLogger("app.rate_limit")

# While Redis is down the overall limit is counted here instead. This count is separate from the one in Redis, so an
# address has two allowances, each with its own minute, while Redis goes or comes back.
_while_redis_is_down = InMemoryRateLimiter()

# The Entra token-issuance callout is a Tier-0 sign-in dependency called from Entra's own IPs, not end
# users; the per-IP global limiter must never throttle it or it would break sign-in tenant-wide (W3.3).
# Stripe webhooks come from Stripe IPs and also must not be rate limited per-IP.
_RATE_LIMIT_EXEMPT = ("/api/v1/entra/token-issuance", "/webhooks/stripe")


class GlobalRateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        if request.url.path in _RATE_LIMIT_EXEMPT:
            return await call_next(request)
        limit = get_settings().RATE_LIMIT_GLOBAL_PER_MINUTE
        try:
            try:
                await limit_by_address(request, "global", limit, 60)
            except RedisError as exc:
                logger.error("redis unavailable, overall limit counted in memory: %s", type(exc).__name__)
                await _while_redis_is_down.hit(client_address(request), limit, 60)
        except RateLimitError as exc:  # raised outside the app's own error handling, so answer here
            return app_error_handler(request, exc)
        return await call_next(request)
