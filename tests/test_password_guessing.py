"""Password guessing: the lockout is saved, limits count the caller's own address, and going over is a 429.

The lockout used to be changed in the database and then lost, because the refusal was raised before anything was
saved. `fresh_client` closes every request's session without committing, as production does, so it shows that.
"""
from __future__ import annotations

import asyncio
import hashlib
from types import SimpleNamespace

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

from app.core.config import get_settings
from app.main import app
from app.models import AuditEvent, Credential, Membership, Organization, Role, User
from app.security.hashing import hash_password
from app.services.email_service import EmailService

EMAIL = "person@example.com"
PASSWORD = "StrongPass1!"
NEW_PASSWORD = "EvenStronger2!"
REAL, OTHER = "203.0.113.7", "198.51.100.9"


@pytest.fixture()
async def person(session_factory):
    async with session_factory() as s:
        user, org = User(email=EMAIL, normalized_email=EMAIL, is_verified=True), Organization(name="First", slug="first")
        s.add_all([user, org])
        await s.flush()
        s.add_all([
            Membership(user_id=user.id, org_id=org.id, role=Role.ADMIN),
            Credential(user_id=user.id, password_hash=hash_password(PASSWORD)),
        ])
        await s.commit()
        return user.id


@pytest.fixture(autouse=True)
def still_clock(monkeypatch):
    """The limit for everyone counts in fixed 15-minute periods; no test may straddle two."""
    monkeypatch.setattr("app.services.auth_service.time", SimpleNamespace(time=lambda: 1_800_000_000))


@pytest.fixture()
def codes(monkeypatch):
    sent = []

    async def capture(self, to_email, otp):
        sent.append(otp)

    monkeypatch.setattr(EmailService, "send_password_reset_email", capture)
    return sent


async def _login(client, password="WrongPass1!", email=EMAIL, forwarded=None):
    headers = {"X-Forwarded-For": forwarded} if forwarded else {}
    r = await client.post("/api/v1/login", json={"email": email, "password": password}, headers=headers)
    return r.status_code, r.json().get("error", {}).get("code")


async def _audit(session_factory) -> list[str]:
    async with session_factory() as s:
        return list((await s.execute(select(AuditEvent.action).order_by(AuditEvent.created_at))).scalars())


async def _lock(client):
    assert [await _login(client) for _ in range(5)] == [(401, "invalid_credentials")] * 5


# --- the lockout ---------------------------------------------------------------------------------------------


async def test_five_wrong_passwords_lock_the_account_and_are_recorded(fresh_client, session_factory, person):
    await _lock(fresh_client)
    assert await _login(fresh_client, PASSWORD) == (401, "account_locked")
    assert await _audit(session_factory) == ["login_failed"] * 5 + ["account_locked"]


@pytest.mark.parametrize("disabled", [False, True])
async def test_the_answers_are_the_same_for_an_email_with_no_account(fresh_client, session_factory, person, disabled):
    async with session_factory() as s:
        await s.execute(update(User).values(is_active=not disabled))
        await s.commit()

    async def answers(email, forwarded):
        got = []
        for _ in range(7):
            r = await fresh_client.post(
                "/api/v1/login", json={"email": email, "password": "WrongPass1!"}, headers={"X-Forwarded-For": forwarded}
            )
            got.append((r.status_code, r.json()))
        return got

    real = await answers(EMAIL, REAL)
    assert [body["error"]["code"] for _, body in real] == ["invalid_credentials"] * 5 + ["account_locked"] * 2
    assert await answers("nobody@example.com", OTHER) == real


async def test_the_lock_lasts_fifteen_minutes_and_tries_during_it_do_not_make_it_longer(fresh_client, person, fake_redis, monkeypatch):
    waits = []

    async def expire(key, ttl):
        if key.startswith("password_tries:"):
            waits.append((key, ttl))

    monkeypatch.setattr(fake_redis, "expire", expire)
    await _lock(fresh_client)
    assert {ttl for _, ttl in waits} == {900} and len(waits) == 10
    for _ in range(3):
        assert await _login(fresh_client) == (401, "account_locked")
    assert len(waits) == 10
    for key, _ in waits:  # what Redis does when the time is up
        fake_redis.store.pop(key, None)
    assert await _login(fresh_client, PASSWORD) == (200, None)


async def test_a_right_password_clears_the_count(fresh_client, person, fake_redis):
    for _ in range(4):
        await _login(fresh_client)
    assert await _login(fresh_client, PASSWORD) == (200, None)
    assert not [key for key in fake_redis.store if key.startswith("password_tries:")]


async def test_guesses_sent_at_the_same_moment_do_not_get_past_the_lock(fresh_client, person):
    got = await asyncio.gather(*[_login(fresh_client) for _ in range(9)])
    assert sorted(code for _, code in got) == ["account_locked"] * 4 + ["invalid_credentials"] * 5


async def test_a_stranger_cannot_lock_the_real_person_out_from_one_address(fresh_client, person):
    assert [(await _login(fresh_client, forwarded=REAL))[1] for _ in range(9)] == ["invalid_credentials"] * 5 + ["account_locked"] * 4
    assert await _login(fresh_client, PASSWORD, forwarded=OTHER) == (200, None)


async def test_guesses_from_many_addresses_lock_the_email_for_everyone(fresh_client, session_factory, person, fake_redis):
    got = [(await _login(fresh_client, forwarded=f"192.0.2.{i // 5}"))[1] for i in range(50)]
    assert got == ["invalid_credentials"] * 50
    assert await _login(fresh_client, PASSWORD, forwarded=OTHER) == (401, "account_locked")
    async with session_factory() as s:
        locked = await s.execute(select(AuditEvent.event_metadata).where(AuditEvent.action == "account_locked"))
        assert sorted(m["locked_for"] for m in locked.scalars()) == ["address"] * 9 + ["everyone"]
    # Trying during that lock does not give the real person a longer one of their own.
    for _ in range(7):
        assert await _login(fresh_client, PASSWORD, forwarded=OTHER) == (401, "account_locked")
    fake_redis.store = {k: v for k, v in fake_redis.store.items() if ":all:" not in k}  # the period ends
    assert await _login(fresh_client, PASSWORD, forwarded=OTHER) == (200, None)


async def test_tries_refused_by_the_lock_do_not_add_to_the_limit_for_everyone(fresh_client, person, fake_redis):
    for _ in range(60):
        await _login(fresh_client, forwarded=REAL)
        fake_redis.store.pop(f"login:{REAL}", None)  # the per-minute limit is not what this measures
        fake_redis.store.pop(f"global:{REAL}", None)
    assert await _login(fresh_client, PASSWORD, forwarded=OTHER) == (200, None)


async def test_signing_in_before_verifying_the_email_does_not_lock(fresh_client, session_factory, person):
    async def verified(value):
        async with session_factory() as s:
            await s.execute(update(User).values(is_verified=value))
            await s.commit()

    await verified(False)
    assert [await _login(fresh_client, PASSWORD) for _ in range(6)] == [(401, "email_not_verified")] * 6
    await verified(True)
    assert await _login(fresh_client, PASSWORD) == (200, None)


async def test_guessing_before_registering_does_not_lock_the_new_account(fresh_client, sent_otps):
    await _lock(fresh_client)
    body = {"email": EMAIL, "password": PASSWORD, "display_name": "P", "org_name": "P Org"}
    assert (await fresh_client.post("/api/v1/register", json=body)).status_code in (200, 201)
    r = await fresh_client.post("/api/v1/verify-email", json={"email": EMAIL, "otp": sent_otps[-1]})
    assert r.status_code == 200, r.text
    assert await _login(fresh_client, PASSWORD) == (200, None)


async def test_a_password_reset_unlocks_the_account(fresh_client, person, codes):
    """A stranger can lock someone out by guessing. The emailed code proves who the person is, so it lets them in."""
    await _lock(fresh_client)
    assert await _login(fresh_client, PASSWORD) == (401, "account_locked")
    await fresh_client.post("/api/v1/password-reset/request", json={"email": EMAIL})
    r = await fresh_client.post(
        "/api/v1/password-reset/confirm", json={"email": EMAIL, "otp": codes[-1], "new_password": NEW_PASSWORD}
    )
    assert r.status_code == 200, r.text
    assert await _login(fresh_client, NEW_PASSWORD) == (200, None)


async def test_reset_codes_allow_at_most_fifteen_guesses_an_hour_and_wrong_ones_do_not_unlock(fresh_client, person, codes):
    """Five guesses a code, three codes an hour, however many addresses the guesses come from."""
    await _lock(fresh_client)
    sent = [
        (await fresh_client.post("/api/v1/password-reset/request", json={"email": EMAIL}, headers={"X-Forwarded-For": f"192.0.2.{i}"})).status_code
        for i in range(4)
    ]
    assert (sent, len(codes)) == ([200, 200, 200, 429], 3)
    wrong = "000000" if codes[-1] != "000000" else "111111"
    for i, otp in enumerate([wrong] * 5 + [codes[-1]]):
        r = await fresh_client.post(
            "/api/v1/password-reset/confirm", json={"email": EMAIL, "otp": otp, "new_password": NEW_PASSWORD},
            headers={"X-Forwarded-For": f"192.0.2.{i}"},
        )
        assert (r.status_code, r.json()["error"]["code"]) == (422, "otp_invalid")
    assert await _login(fresh_client, PASSWORD) == (401, "account_locked")


async def test_an_unknown_email_is_recorded_without_the_address(fresh_client, session_factory):
    assert await _login(fresh_client, email="Nobody@example.com") == (401, "invalid_credentials")
    async with session_factory() as s:
        event = (await s.execute(select(AuditEvent))).scalar_one()
    assert (event.action, event.event_metadata) == (
        "login_failed", {"email_hash": hashlib.sha256(b"nobody@example.com").hexdigest()})


# --- whose address is counted ----------------------------------------------------------------------------------


async def test_one_caller_using_up_the_limit_does_not_stop_another(fresh_client):
    got = [(await _login(fresh_client, email=f"nobody{i}@example.com", forwarded=REAL))[0] for i in range(11)]
    assert got == [401] * 10 + [429]
    assert (await _login(fresh_client, email="nobody@example.com", forwarded=OTHER))[0] == 401


async def test_a_caller_cannot_fake_a_new_address(fresh_client):
    """Azure adds the real address at the end of whatever the caller sent, so only the last one counts."""
    got = [(await _login(fresh_client, email=f"nobody{i}@example.com", forwarded=f"192.0.2.{i}, {REAL}"))[0] for i in range(11)]
    assert got == [401] * 10 + [429]


async def test_a_second_header_line_cannot_fake_an_address_either(fresh_client):
    got = []
    for i in range(11):
        r = await fresh_client.post(
            "/api/v1/login", json={"email": f"nobody{i}@example.com", "password": "x"},
            headers=[("X-Forwarded-For", f"192.0.2.{i}"), ("X-Forwarded-For", REAL)],
        )
        got.append(r.status_code)
    assert got == [401] * 10 + [429]


async def test_the_overall_limit_is_a_429_and_counts_the_real_address(fresh_client):
    limit = get_settings().RATE_LIMIT_GLOBAL_PER_MINUTE
    async with AsyncClient(transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://test") as c:
        got = [await c.get("/api/v1/health", headers={"X-Forwarded-For": f"192.0.2.{i}, {REAL}"}) for i in range(limit + 1)]
        other = await c.get("/api/v1/health", headers={"X-Forwarded-For": OTHER})
    assert [r.status_code for r in got] == [200] * limit + [429]
    assert got[-1].json() == {"error": {"code": "rate_limited", "message": "Rate limit exceeded"}}
    assert other.status_code == 200
