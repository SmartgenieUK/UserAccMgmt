"""Redis down: only what needs Redis stops, with a clear 503. Everything else keeps working."""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from redis.exceptions import ConnectionError as RedisDown

from app.core.config import get_settings
from app.db.redis import init_redis
from app.main import app

UNAVAILABLE = {"error": {"code": "temporarily_unavailable", "message": "Temporarily unavailable. Try again shortly."}}


class DownRedis:
    def __getattr__(self, name):
        async def fail(*args, **kwargs):
            raise RedisDown("Error connecting to redis.internal:6380")

        return fail


@pytest.fixture()
async def down(client):
    app.state.redis = DownRedis()
    return client


async def test_what_does_not_need_redis_keeps_working(down):
    assert (await down.get("/api/v1/health")).status_code == 200
    assert (await down.get("/api/v1/me")).status_code in (401, 403)
    r = await down.post("/api/v1/refresh", json={"refresh_token": "made-up.key"})
    assert r.status_code == 401


@pytest.mark.parametrize("path, body", [
    ("/api/v1/login", {"email": "a@example.com", "password": "WrongPass1!"}),
    ("/api/v1/password-reset/request", {"email": "a@example.com"}),
    ("/api/v1/verify-email", {"email": "a@example.com", "otp": "123456"}),
])
async def test_what_needs_redis_says_try_again(down, path, body, caplog):
    r = await down.post(path, json=body)
    assert (r.status_code, r.json()) == (503, UNAVAILABLE)
    assert "redis unavailable" in caplog.text


async def test_not_ready(down):
    r = await down.get("/api/v1/ready")
    assert (r.status_code, r.json()) == (503, UNAVAILABLE)


async def test_a_silent_redis_is_given_up_on(monkeypatch):
    """Without a time limit, a Redis that takes the connection and never answers would hang every request."""
    seen = {}

    class Fake:
        async def ping(self):
            return True

    def from_url(url, **options):
        seen.update(options)
        return Fake()

    monkeypatch.setattr("app.db.redis.Redis.from_url", from_url)
    settings = get_settings().model_copy(update={"REDIS_URL": "redis://x"})
    await init_redis(settings, SimpleNamespace(state=SimpleNamespace()))
    assert seen["socket_timeout"] and seen["socket_connect_timeout"]
