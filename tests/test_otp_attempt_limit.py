"""An emailed code stops working after 5 wrong tries, whatever it was sent for (as POST /oauth/verify already does)."""
from __future__ import annotations

import pytest

from app.core.config import get_settings
from app.core.exceptions import ValidationError
from app.core.hooks import HookManager
from app.services.audit_service import AuditService
from app.services.auth_service import AuthService
from app.services.email_service import EmailService
from app.services.token_service import TokenService

KEY = "person@example.com"
CODE = "123456"
PURPOSES = ["password_reset", "email_verify", "email_change"]


@pytest.fixture()
def service(db_session, fake_redis):
    settings = get_settings()
    return AuthService(
        db_session, settings, HookManager(settings), TokenService(db_session, settings), EmailService(settings),
        AuditService(db_session, settings), redis=fake_redis,
    )


async def _wrong(service, purpose, times):
    for _ in range(times):
        with pytest.raises(ValidationError) as refused:
            await service._verify_otp(KEY, "000000", purpose)
        assert refused.value.code == "otp_invalid"


@pytest.mark.parametrize("purpose", PURPOSES)
async def test_the_right_code_is_refused_after_five_wrong_tries(service, purpose):
    await service._store_otp(KEY, CODE, purpose)
    await _wrong(service, purpose, 5)
    with pytest.raises(ValidationError) as refused:
        await service._verify_otp(KEY, CODE, purpose)
    assert refused.value.code == "otp_invalid"


async def test_the_right_code_still_works_on_the_fifth_try_and_only_once(service):
    await service._store_otp(KEY, CODE, "password_reset")
    await _wrong(service, "password_reset", 4)
    await service._verify_otp(KEY, CODE, "password_reset")
    with pytest.raises(ValidationError):
        await service._verify_otp(KEY, CODE, "password_reset")


async def test_a_new_code_gets_its_own_five_tries(service):
    await service._store_otp(KEY, CODE, "password_reset")
    await _wrong(service, "password_reset", 5)
    await service._store_otp(KEY, "654321", "password_reset")
    await _wrong(service, "password_reset", 4)
    await service._verify_otp(KEY, "654321", "password_reset")


async def test_wrong_tries_for_one_purpose_do_not_use_up_another(service):
    await service._store_otp(KEY, CODE, "password_reset")
    await service._store_otp(KEY, CODE, "email_verify")
    await _wrong(service, "email_verify", 5)
    await service._verify_otp(KEY, CODE, "password_reset")


async def test_a_parallel_guess_past_the_limit_is_refused_even_if_right(service, fake_redis):
    # Other requests have already counted five tries, but the code has not been deleted yet.
    await service._store_otp(KEY, CODE, "password_reset")
    fake_redis.store[f"otp:password_reset:{KEY}:attempts"] = "5"
    with pytest.raises(ValidationError):
        await service._verify_otp(KEY, CODE, "password_reset")


async def test_a_code_another_request_just_used_is_refused(service, fake_redis, monkeypatch):
    await service._store_otp(KEY, CODE, "password_reset")

    async def already_deleted(key):
        return 0

    monkeypatch.setattr(fake_redis, "delete", already_deleted)
    with pytest.raises(ValidationError):
        await service._verify_otp(KEY, CODE, "password_reset")


async def test_reset_route_refuses_the_right_code_after_five_wrong_tries(client, monkeypatch, sent_otps):
    async def _capture(self, to_email, otp):
        sent_otps.append(otp)

    monkeypatch.setattr(EmailService, "send_password_reset_email", _capture)
    register = {"email": KEY, "password": "FirstPass123!", "display_name": "P", "org_name": "P Org"}
    assert (await client.post("/api/v1/register", json=register)).status_code in (200, 201)
    assert (await client.post("/api/v1/password-reset/request", json={"email": KEY})).status_code == 200
    code = sent_otps[-1]
    wrong = "000000" if code != "000000" else "111111"
    for otp in [wrong] * 5 + [code]:
        r = await client.post(
            "/api/v1/password-reset/confirm", json={"email": KEY, "otp": otp, "new_password": "SecondPass123!"}
        )
        assert (r.status_code, r.json()["error"]["code"]) == (422, "otp_invalid")
