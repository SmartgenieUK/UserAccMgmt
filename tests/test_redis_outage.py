"""Redis down: only what needs Redis stops, with a clear 503. Everything else keeps working.

The outages are real connections: one address that refuses, and one that accepts and never answers.
"""
from __future__ import annotations

import asyncio
import time

import pytest
from redis.asyncio import Redis

from app.core.config import get_settings
from app.db.redis import init_redis
from app.main import app
from app.services.rate_limit_service import count_hit
from tests.test_password_guessing import EMAIL, NEW_PASSWORD, PASSWORD, person  # noqa: F401  (fixture)

UNAVAILABLE = {"error": {"code": "temporarily_unavailable", "message": "Temporarily unavailable. Try again shortly."}}
REFUSES = "redis://127.0.0.1:1"


async def _use(monkeypatch, url):
    """Connect as start-up does, with the start-up check passing, so the outage comes afterwards."""

    async def answered(self):
        return True

    with monkeypatch.context() as m:
        m.setattr(Redis, "ping", answered)
        await init_redis(get_settings().model_copy(update={"REDIS_URL": url}), app)


async def _signed_in(client):
    r = await client.post("/api/v1/login", json={"email": EMAIL, "password": PASSWORD})
    return r.json()["refresh_token"], {"Authorization": f"Bearer {r.json()['access_token']}"}


async def test_a_signed_in_person_keeps_working(fresh_client, person, monkeypatch):  # noqa: F811
    refresh, headers = await _signed_in(fresh_client)
    await _use(monkeypatch, REFUSES)
    assert (await fresh_client.get("/api/v1/health")).status_code == 200
    assert (await fresh_client.get("/api/v1/me", headers=headers)).json()["email"] == EMAIL
    r = await fresh_client.post("/api/v1/refresh", json={"refresh_token": refresh})
    assert r.status_code == 200
    headers = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert (await fresh_client.get("/api/v1/entitlements/me?product=devgenie", headers=headers)).status_code == 200


@pytest.mark.parametrize("path, body", [
    ("/api/v1/login", {"email": EMAIL, "password": PASSWORD}),
    ("/api/v1/password-reset/request", {"email": EMAIL}),
    ("/api/v1/password-reset/confirm", {"email": EMAIL, "otp": "123456", "new_password": NEW_PASSWORD}),
    ("/api/v1/verify-email", {"email": EMAIL, "otp": "123456"}),
    ("/api/v1/auth/token", {"client_id": "made-up", "client_secret": "made-up"}),
])
async def test_what_needs_redis_says_try_again(fresh_client, person, monkeypatch, path, body, caplog):  # noqa: F811
    await _use(monkeypatch, REFUSES)
    r = await fresh_client.post(path, json=body)
    assert (r.status_code, r.json()) == (503, UNAVAILABLE)
    assert "redis unavailable" in caplog.text


@pytest.mark.parametrize("path, body", [
    ("/api/v1/change-password", {"new_password": NEW_PASSWORD}),
    ("/api/v1/change-email/request", {"new_email": "new@example.com"}),
])
async def test_a_stolen_login_cannot_guess_the_password(fresh_client, person, monkeypatch, path, body):  # noqa: F811
    """These two check the current password, so they count tries as sign-in does and stop when nobody can count."""
    _, headers = await _signed_in(fresh_client)

    async def guess(password="WrongPass1!"):
        r = await fresh_client.post(path, json={**body, "current_password": password}, headers=headers)
        return r.status_code, r.json()["error"]["code"]

    assert [await guess() for _ in range(5)] == [(401, "invalid_password")] * 5
    assert await guess(PASSWORD) == (401, "account_locked")
    await _use(monkeypatch, REFUSES)
    assert await guess(PASSWORD) == (503, "temporarily_unavailable")


async def test_not_ready(client, monkeypatch):
    await _use(monkeypatch, REFUSES)
    r = await client.get("/api/v1/ready")
    assert (r.status_code, r.json()) == (503, UNAVAILABLE)


async def test_a_silent_redis_is_given_up_on(client, monkeypatch):
    """Without a time limit, a Redis that takes the connection and never answers would hang every request."""

    async def silent(reader, writer):
        await reader.read()
        writer.close()

    server = await asyncio.start_server(silent, "127.0.0.1", 0)
    await _use(monkeypatch, f"redis://127.0.0.1:{server.sockets[0].getsockname()[1]}")
    started = time.monotonic()
    assert (await client.get("/api/v1/health")).status_code == 200
    assert 1.5 < time.monotonic() - started < 10
    await app.state.redis.close()
    server.close()


async def test_a_count_gets_its_end_time_in_the_same_step():
    """Set separately, the end time is lost if Redis goes away between the two, and the caller stays refused for good."""
    sent = []

    class Pipeline:
        def set(self, *args, **kwargs):
            sent.append(("set", args, kwargs))

        def incr(self, *args):
            sent.append(("incr", args))

        async def execute(self):
            return [True, 1]

    class Client:
        def pipeline(self):
            return Pipeline()

    assert await count_hit(Client(), "k", 60) == 1
    assert sent == [("set", ("k", 0), {"ex": 60, "nx": True}), ("incr", ("k",))]
