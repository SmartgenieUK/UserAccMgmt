from __future__ import annotations

import logging

from redis.exceptions import RedisError
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from app.core.config import get_settings
from app.core.exceptions import RateLimitError, app_error_handler
from app.services.rate_limit_service import limit_by_address

logger = logging.getLogger("app.rate_limit")


# The Entra token-issuance callout is a Tier-0 sign-in dependency called from Entra's own IPs, not end
# users; the per-IP global limiter must never throttle it or it would break sign-in tenant-wide (W3.3).
# Stripe webhooks come from Stripe IPs and also must not be rate limited per-IP.
_RATE_LIMIT_EXEMPT = ("/api/v1/entra/token-issuance", "/webhooks/stripe")


class GlobalRateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        if request.url.path in _RATE_LIMIT_EXEMPT:
            return await call_next(request)
        settings = get_settings()
        try:
            await limit_by_address(request, "global", settings.RATE_LIMIT_GLOBAL_PER_MINUTE, 60)
        except RateLimitError as exc:  # raised outside the app's own error handling, so answer here
            return app_error_handler(request, exc)
        except RedisError as exc:  # only the overall limit is off; sign-in and codes need Redis and refuse on their own
            logger.error("redis unavailable, overall limit off: %s", type(exc).__name__)
        return await call_next(request)
