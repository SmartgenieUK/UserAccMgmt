from __future__ import annotations

import logging

from fastapi.responses import JSONResponse
from fastapi import Request
from redis.exceptions import RedisError

logger = logging.getLogger("app.errors")


class AppError(Exception):
    def __init__(self, detail: str, status_code: int = 400, code: str = "error"):
        self.detail = detail
        self.status_code = status_code
        self.code = code
        super().__init__(detail)


class AuthError(AppError):
    def __init__(self, detail: str = "Authentication failed", code: str = "auth_failed"):
        super().__init__(detail, status_code=401, code=code)


class ForbiddenError(AppError):
    def __init__(self, detail: str = "Forbidden", code: str = "forbidden"):
        super().__init__(detail, status_code=403, code=code)


class NotFoundError(AppError):
    def __init__(self, detail: str = "Not found", code: str = "not_found"):
        super().__init__(detail, status_code=404, code=code)


class ConflictError(AppError):
    def __init__(self, detail: str = "Conflict", code: str = "conflict"):
        super().__init__(detail, status_code=409, code=code)


class ValidationError(AppError):
    def __init__(self, detail: str = "Validation error", code: str = "validation_error"):
        super().__init__(detail, status_code=422, code=code)


class RateLimitError(AppError):
    def __init__(self, detail: str = "Rate limit exceeded", code: str = "rate_limited"):
        super().__init__(detail, status_code=429, code=code)


class ActivationError(AppError):
    """A Stripe event whose effect could not be applied. 500, so Stripe retries it; the reason is the message."""

    def __init__(self, reason: str, org_id: str | None = None):
        super().__init__(reason, status_code=500, code="activation_failed")
        self.reason = reason
        self.org_id = org_id


def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.code, "message": exc.detail}},
    )


def redis_error_handler(request: Request, exc: RedisError) -> JSONResponse:
    logger.error("redis unavailable: %s", type(exc).__name__, extra={"path": request.url.path})
    return app_error_handler(
        request, AppError("Temporarily unavailable. Try again shortly.", status_code=503, code="temporarily_unavailable")
    )
