"""Redis down: only what needs Redis stops, with a clear 503. Everything else keeps working.

The outages are real connections: one address that refuses, and one that accepts and never answers.
"""
from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace

import pytest
from httpx import ASGITransport, AsyncClient
from redis.asyncio import Redis
from redis.exceptions import ConnectionError as RedisDown
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import get_settings
from app.core.exceptions import RateLimitError
from app.db.redis import init_redis
from app.db.session import get_session
from app.main import app
from app.models import Credential
from app.services.oauth_service import OAuthState, OAuthStateStore
from app.services.rate_limit_service import InMemoryRateLimiter, count_hit
from tests.conftest import FakePipeline
from tests.test_password_guessing import EMAIL, NEW_PASSWORD, PASSWORD, _audit, codes, person  # noqa: F401  (fixtures)

UNAVAILABLE = {"error": {"code": "temporarily_unavailable", "message": "Temporarily unavailable. Try again shortly."}}
REFUSES = "redis://127.0.0.1:1"


@pytest.fixture(autouse=True)
def redis_was_up(monkeypatch):
    """Each test starts, and leaves the next one, with no outage remembered."""
    monkeypatch.setattr("app.middleware.rate_limit._skip_redis_until", 0.0, raising=False)
    monkeypatch.setattr("app.middleware.rate_limit._while_redis_is_down", InMemoryRateLimiter())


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


async def test_the_overall_limit_still_counts(client, monkeypatch):
    await _use(monkeypatch, REFUSES)
    limit = get_settings().RATE_LIMIT_GLOBAL_PER_MINUTE
    got = [(await client.get("/api/v1/health", headers={"X-Forwarded-For": "203.0.113.7"})).status_code for _ in range(limit + 1)]
    assert got == [200] * limit + [429]
    assert (await client.get("/api/v1/health", headers={"X-Forwarded-For": "198.51.100.9"})).status_code == 200


async def test_a_reset_that_was_saved_says_so(fresh_client, person, codes, fake_redis, monkeypatch):  # noqa: F811
    """Redis going away after the save: the password has changed, so "try again" would be wrong."""
    await fresh_client.post("/api/v1/password-reset/request", json={"email": EMAIL})
    delete = fake_redis.delete

    async def fails_on_tries(key):
        if key.startswith("password_tries:"):
            raise RedisDown("gone")
        return await delete(key)

    monkeypatch.setattr(fake_redis, "delete", fails_on_tries)
    r = await fresh_client.post("/api/v1/password-reset/confirm", json={"email": EMAIL, "otp": codes[-1], "new_password": NEW_PASSWORD})
    assert r.status_code == 200
    r = await fresh_client.post("/api/v1/login", json={"email": EMAIL, "password": NEW_PASSWORD})
    assert r.status_code == 200


@pytest.mark.parametrize("path, body", [
    ("/api/v1/ready", None),
    ("/api/v1/change-password", {"current_password": PASSWORD, "new_password": NEW_PASSWORD}),
])
async def test_no_database_connection_is_held_while_waiting_for_redis(engine, person, fake_redis, monkeypatch, path, body):  # noqa: F811
    """There are few connections, so holding one through a slow Redis would stop everyone else."""
    held = []
    sessions = async_sessionmaker(engine, expire_on_commit=False)

    async def per_request_session():
        async with sessions() as s:
            current.append(s)
            yield s

    current = []

    class Pipeline(FakePipeline):
        async def execute(self):
            held.append(current[-1].in_transaction() if current else False)
            return await super().execute()

    async def ping():
        held.append(current[-1].in_transaction())

    app.dependency_overrides[get_session] = per_request_session
    app.state.redis = fake_redis
    fake_redis.ping = ping
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
            _, headers = await _signed_in(c)
            monkeypatch.setattr(fake_redis, "pipeline", lambda: Pipeline(fake_redis))
            current.clear()
            r = await (c.post(path, json=body, headers=headers) if body else c.get(path))
    finally:
        app.dependency_overrides.clear()
        app.state.redis = None
    assert r.status_code == 200
    assert len(held) >= 2 and not any(held)


@pytest.mark.parametrize("path, body", [
    ("/api/v1/change-password", {"new_password": NEW_PASSWORD}),
    ("/api/v1/change-email/request", {"new_email": "new@example.com"}),
])
async def test_an_account_with_no_password_is_refused(fresh_client, person, session_factory, path, body):  # noqa: F811
    _, headers = await _signed_in(fresh_client)
    async with session_factory() as s:
        await s.execute(delete(Credential))
        await s.commit()
    r = await fresh_client.post(path, json={**body, "current_password": PASSWORD}, headers=headers)
    assert (r.status_code, r.json()["error"]["code"]) == (401, "invalid_password")


async def test_a_sign_in_state_works_once_even_for_two_requests_together(fake_redis):
    store = OAuthStateStore(fake_redis, get_settings())
    await store.store("s", OAuthState(code_verifier="v", redirect_uri=None))
    read = fake_redis.get

    async def slow_get(key):
        value = await read(key)
        await asyncio.sleep(0)
        return value

    fake_redis.get = slow_get
    got = await asyncio.gather(store.consume("s"), store.consume("s"), return_exceptions=True)
    assert sorted(type(x).__name__ for x in got) == ["AuthError", "OAuthState"]


async def test_the_limit_in_memory_forgets_addresses_that_are_done(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr("app.services.rate_limit_service.time", SimpleNamespace(time=lambda: now[0]))
    limiter = InMemoryRateLimiter()
    for key in "abc":
        await limiter.hit(key, 5, 60)
    now[0] += 30
    await limiter.hit("d", 5, 60)
    now[0] += 31
    kept = limiter._store
    await limiter.hit("e", 5, 60)
    assert set(limiter._store) == {"d", "e"}  # a, b and c have ended; d has not
    swept = limiter._store
    assert swept is not kept
    now[0] += 59
    await limiter.hit("f", 5, 60)
    assert limiter._store is swept  # at most one sweep a period, however many callers there are


async def test_the_request_log_shows_the_wait_for_redis_and_the_refusal(client, monkeypatch, caplog):
    async def slow(*args):
        await asyncio.sleep(0.2)
        raise RateLimitError()

    monkeypatch.setattr("app.middleware.rate_limit.limit_by_address", slow)
    with caplog.at_level("INFO", logger="app.request"):
        assert (await client.get("/api/v1/health")).status_code == 429
    [line] = [r for r in caplog.records if r.name == "app.request"]
    assert line.status_code == 429 and line.duration_ms >= 200


async def test_a_wrong_current_password_is_not_recorded_as_a_sign_in(fresh_client, person, session_factory):  # noqa: F811
    _, headers = await _signed_in(fresh_client)
    body = {"current_password": "WrongPass1!", "new_password": NEW_PASSWORD}
    await fresh_client.post("/api/v1/change-password", json=body, headers=headers)
    assert await _audit(session_factory) == ["login_success", "current_password_failed"]


async def test_not_ready(client, monkeypatch):
    await _use(monkeypatch, REFUSES)
    r = await client.get("/api/v1/ready")
    assert (r.status_code, r.json()) == (503, UNAVAILABLE)


@pytest.fixture
async def silent_redis(monkeypatch):
    """A Redis that takes the connection and never answers. Gives the list of connections it was sent."""
    connections = []

    async def silent(reader, writer):
        connections.append(writer)
        await reader.read()
        writer.close()

    server = await asyncio.start_server(silent, "127.0.0.1", 0)
    await _use(monkeypatch, f"redis://127.0.0.1:{server.sockets[0].getsockname()[1]}")
    yield connections
    await app.state.redis.close()
    server.close()


async def _timed(request):
    started = time.monotonic()
    return await request, time.monotonic() - started


async def test_a_silent_redis_does_not_make_devgenie_give_up(client, silent_redis):
    """DevGenie gives its whole account lookup 2 seconds. After one short wait the next requests leave Redis alone."""
    lookup = "/internal/entitlements/by-subject?provider=entra&oid=o&product=devgenie"
    r, took = await _timed(client.get(lookup))
    assert r.status_code == 404 and took < 1  # 404: no service secret is set here
    assert len(silent_redis) == 1
    assert (await client.get(lookup)).status_code == 404
    assert len(silent_redis) == 1


async def test_sign_in_stays_closed_while_redis_is_silent(fresh_client, person, silent_redis):  # noqa: F811
    for _ in range(2):  # the second one skips the overall limit's wait, never sign-in's own count
        r, took = await _timed(fresh_client.post("/api/v1/login", json={"email": EMAIL, "password": PASSWORD}))
        assert (r.status_code, r.json()) == (503, UNAVAILABLE)
        assert took < 4


async def test_the_overall_limit_goes_back_to_redis(client, fake_redis, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr("app.middleware.rate_limit.time", SimpleNamespace(monotonic=lambda: now[0]))
    await _use(monkeypatch, REFUSES)
    await client.get("/api/v1/health")
    app.state.redis = fake_redis
    counted = []
    execute = FakePipeline.execute

    async def counting(self):
        counted.append(1)
        return await execute(self)

    monkeypatch.setattr(FakePipeline, "execute", counting)
    now[0] += 4
    await client.get("/api/v1/health")
    assert not counted
    now[0] += 2
    await client.get("/api/v1/health")
    assert counted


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
