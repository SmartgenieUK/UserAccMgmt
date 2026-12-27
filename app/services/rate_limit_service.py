from __future__ import annotations

import logging
import time

from fastapi import Request
from redis.asyncio import Redis

from app.core.config import Settings
from app.core.exceptions import RateLimitError
from app.db.redis import get_redis

logger = logging.getLogger("app.rate_limit")


async def count_hit(redis: Redis, key: str, period_seconds: int) -> int:
    """Add one to a counter that ends period_seconds after its first hit. Both go in one transaction: a counter left
    without an end time, because Redis went away in between, would refuse its caller for good."""
    pipe = redis.pipeline()
    pipe.set(key, 0, ex=period_seconds, nx=True)
    pipe.incr(key)
    return (await pipe.execute())[1]


class InMemoryRateLimiter:
    def __init__(self):
        self._store: dict[str, tuple[int, float]] = {}
        self._sweep_at = 0.0

    async def hit(self, key: str, limit: int, period_seconds: int) -> None:
        now = time.time()
        if now >= self._sweep_at:  # drop the counts that have ended, at most once a period
            self._store = {k: v for k, v in self._store.items() if v[1] >= now}
            self._sweep_at = now + period_seconds
        count, reset_at = self._store.get(key, (0, now + period_seconds))
        if now > reset_at:
            count, reset_at = 0, now + period_seconds
        count += 1
        self._store[key] = (count, reset_at)
        if count > limit:
            raise RateLimitError()


class RateLimiter:
    def __init__(self, redis: Redis | None):
        self.redis = redis
        self.memory = InMemoryRateLimiter()

    async def hit(self, key: str, limit: int, period_seconds: int) -> None:
        if not self.redis:
            await self.memory.hit(key, limit, period_seconds)
            return
        if await count_hit(self.redis, key, period_seconds) > limit:
            raise RateLimitError()


async def limit_emails(redis: Redis | None, settings: Settings, normalized_email: str, invitation: bool = False) -> None:
    """Call before emailing a code or an invitation. The address's own limit comes first, so what it refuses does not
    use up the caps. Invitations get a third of the hour, so that they cannot stop everyone else's codes."""
    if not redis:
        return
    limiter = RateLimiter(redis)
    for key, limit, period in (
        (f"email_recipient:{normalized_email}", settings.RATE_LIMIT_EMAIL_PER_RECIPIENT_PER_HOUR, 3600),
        ("emails:invitations", settings.RATE_LIMIT_EMAILS_PER_HOUR // 3 if invitation else 0, 3600),
        ("emails:minute", settings.RATE_LIMIT_EMAILS_PER_MINUTE, 60),
        ("emails:hour", settings.RATE_LIMIT_EMAILS_PER_HOUR, 3600),
    ):
        if limit or key.startswith("email_recipient:"):
            try:
                await limiter.hit(key, limit, period)
            except RateLimitError:
                what = "Invitation" if invitation else "Email"
                raise RateLimitError(f"{what} not sent: too many emails for now. Please try again within an hour.")


def client_address(request: Request) -> str:
    """The caller's address. Azure adds it at the END of X-Forwarded-For and keeps whatever the caller sent before
    it, so only the last entry can be trusted."""
    last = ",".join(request.headers.getlist("x-forwarded-for")).rsplit(",", 1)[-1].strip()
    return last or (request.client.host if request.client else "unknown")


async def limit_by_address(request: Request, key_prefix: str, limit: int, period_seconds: int) -> None:
    address = client_address(request)
    try:
        await RateLimiter(get_redis(request)).hit(f"{key_prefix}:{address}", limit, period_seconds)
    except RateLimitError:
        logger.warning("rate limited", extra={"limit": key_prefix, "address": address})
        raise
