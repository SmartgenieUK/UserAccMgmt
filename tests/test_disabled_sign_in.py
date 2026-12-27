"""A disabled person, or a switched-off workspace, gets no login from any route: password, social or renewal.

Each refusal is the answer that route already gives for something else, so it does not say the account is
disabled. `fresh_client` closes every request's session without committing, as production does.
"""
from __future__ import annotations

import json
from datetime import timedelta

import jwt
import pytest
from sqlalchemy import func, select, update

from app.models import Credential, ExternalIdentity, Membership, Organization, RefreshToken, Role, User
from app.models.enums import ExternalProvider
from app.security.hashing import hash_password, verify_password
from app.services import oauth_providers
from app.services.identity_link_service import IdentityLinkService
from app.utils.time import utcnow

EMAIL = "person@example.com"
PASSWORD = "StrongPass1!"
SUB = "google-sub-1"


@pytest.fixture()
def provider(monkeypatch):
    """The provider's HTTP client is faked; UAM's own parsing and routes are real."""
    answer = {"sub": SUB, "email": EMAIL, "email_verified": True, "hd": EMAIL.partition("@")[2]}

    class Resp:
        def raise_for_status(self):
            return None

        def json(self):
            return dict(answer)

    class Client:
        def __init__(self, *args, **kwargs):
            pass

        async def fetch_token(self, *args, **kwargs):
            return {"access_token": "at"}

        async def get(self, url):
            return Resp()

        async def aclose(self):
            return None

    monkeypatch.setattr(oauth_providers, "AsyncOAuth2Client", Client)
    return answer


@pytest.fixture()
async def person(session_factory):
    """Admin of their first workspace, read-only in a second, linked to Google, with a password."""
    async with session_factory() as s:
        user = User(email=EMAIL, normalized_email=EMAIL, is_verified=True)
        first, second = Organization(name="First", slug="first"), Organization(name="Second", slug="second")
        s.add_all([user, first, second])
        await s.flush()
        s.add_all([
            Membership(user_id=user.id, org_id=first.id, role=Role.ADMIN, created_at=utcnow() - timedelta(days=2)),
            Membership(user_id=user.id, org_id=second.id, role=Role.READONLY, created_at=utcnow() - timedelta(days=1)),
            Credential(user_id=user.id, password_hash=hash_password(PASSWORD)),
            ExternalIdentity(user_id=user.id, provider=ExternalProvider.GOOGLE, provider_user_id=SUB, email=EMAIL),
        ])
        await s.commit()
        return {"user": user.id, "first": first.id, "second": second.id}


async def _set(session_factory, model, row_id, active):
    async with session_factory() as s:
        await s.execute(update(model).where(model.id == row_id).values(is_active=active))
        await s.commit()


async def _login(client, password=PASSWORD, **body):
    return await client.post("/api/v1/login", json={"email": EMAIL, "password": password, **body})


async def _social(client, fake_redis):
    fake_redis.store["oauth:state:st"] = json.dumps({"code_verifier": "v", "redirect_uri": "http://cb"})
    return await client.post("/api/v1/oauth/google/callback", json={"code": "c", "state": "st"})


async def _renew(client, token, **body):
    return await client.post("/api/v1/refresh", json={"refresh_token": token, **body})


def _org(response) -> tuple[str, str]:
    assert response.status_code == 200, response.text
    claims = jwt.decode(response.json()["access_token"], options={"verify_signature": False})
    return claims["org_id"], claims["role"]


# --- a disabled person ---------------------------------------------------------------------------------------


async def test_password_sign_in_answers_a_disabled_person_exactly_like_a_wrong_password(fresh_client, session_factory, person):
    wrong = await _login(fresh_client, password="WrongPass1!")
    await _set(session_factory, User, person["user"], False)
    right = await _login(fresh_client)
    assert (right.status_code, right.json()) == (wrong.status_code, wrong.json())
    assert right.json()["error"]["code"] == "invalid_credentials"


async def test_social_sign_in_refuses_a_disabled_person(fresh_client, session_factory, fake_redis, provider, person):
    await _set(session_factory, User, person["user"], False)
    r = await _social(fresh_client, fake_redis)
    assert (r.status_code, r.json()) == (401, {"error": {"code": "identity_link_unverified", "message": "Email not verified"}})
    async with session_factory() as s:
        assert (await s.execute(select(func.count()).select_from(RefreshToken))).scalar_one() == 0


async def test_a_new_provider_cannot_be_linked_to_a_disabled_person(fresh_client, session_factory, fake_redis, provider, person):
    await _set(session_factory, User, person["user"], False)
    provider["sub"] = "another-google-account"
    assert (await _social(fresh_client, fake_redis)).status_code == 401
    async with session_factory() as s:
        assert (await s.execute(select(ExternalIdentity.provider_user_id))).scalars().all() == [SUB]


async def test_social_sign_in_by_emailed_code_refuses_a_disabled_person(fresh_client, session_factory, fake_redis, provider, person, sent_otps):
    await _set(session_factory, User, person["user"], False)
    provider.update(sub="another-google-account", email_verified=False)
    pending = await _social(fresh_client, fake_redis)
    assert pending.status_code == 202, pending.text
    r = await fresh_client.post("/api/v1/oauth/verify", json={"pending_id": pending.json()["pending_id"], "otp": sent_otps[-1]})
    assert (r.status_code, r.json()["error"]["code"]) == (401, "identity_link_unverified")


@pytest.mark.parametrize("choose", [False, True])
async def test_renewal_refuses_a_disabled_person(fresh_client, session_factory, person, choose):
    token = (await _login(fresh_client)).json()["refresh_token"]
    await _set(session_factory, User, person["user"], False)
    r = await _renew(fresh_client, token, **({"org_id": str(person["second"])} if choose else {}))
    assert (r.status_code, r.json()) == (401, {"error": {"code": "refresh_invalid", "message": "Invalid refresh token"}})


async def test_a_re_enabled_person_can_sign_in_every_way_again(fresh_client, session_factory, fake_redis, provider, person):
    token = (await _login(fresh_client)).json()["refresh_token"]
    await _set(session_factory, User, person["user"], False)
    assert [(await _login(fresh_client)).status_code, (await _social(fresh_client, fake_redis)).status_code,
            (await _renew(fresh_client, token)).status_code] == [401, 401, 401]
    await _set(session_factory, User, person["user"], True)
    for r in (await _login(fresh_client), await _social(fresh_client, fake_redis), await _renew(fresh_client, token)):
        assert _org(r) == (str(person["first"]), "admin")


# --- a switched-off workspace --------------------------------------------------------------------------------


async def test_a_switched_off_workspace_cannot_be_chosen(fresh_client, session_factory, person):
    token = (await _login(fresh_client)).json()["refresh_token"]
    await _set(session_factory, Organization, person["second"], False)
    for r in (await _login(fresh_client, org_id=str(person["second"])), await _renew(fresh_client, token, org_id=str(person["second"]))):
        assert (r.status_code, r.json()["error"]["code"]) == (401, "org_membership_missing")
    assert _org(await _renew(fresh_client, token)) == (str(person["first"]), "admin")


async def test_with_the_oldest_workspace_off_the_next_one_is_used(fresh_client, session_factory, fake_redis, provider, person):
    token = (await _login(fresh_client)).json()["refresh_token"]
    await _set(session_factory, Organization, person["first"], False)
    for r in (await _login(fresh_client), await _social(fresh_client, fake_redis), await _renew(fresh_client, token)):
        assert _org(r) == (str(person["second"]), "readonly")
    async with session_factory() as s:  # the plan lookups for other apps must pick the same one
        membership = await IdentityLinkService(s).primary_membership(await s.get(User, person["user"]))
        assert membership.org_id == person["second"]


async def test_with_every_workspace_off_nobody_signs_in(fresh_client, session_factory, fake_redis, provider, person):
    token = (await _login(fresh_client)).json()["refresh_token"]
    for org in ("first", "second"):
        await _set(session_factory, Organization, person[org], False)
    got = [(r.status_code, r.json()["error"]["code"]) for r in
           (await _login(fresh_client), await _social(fresh_client, fake_redis), await _renew(fresh_client, token))]
    assert got == [(401, "org_membership_missing"), (409, "org_missing"), (401, "org_membership_missing")]
    await _set(session_factory, Organization, person["first"], True)
    assert _org(await _renew(fresh_client, token)) == (str(person["first"]), "admin")


# --- a badly formed refresh token ------------------------------------------------------------------------------


@pytest.mark.parametrize("route", ["refresh", "logout"])
@pytest.mark.parametrize("token", ["nodot", ".", "a.b", "é.é", "00000000-0000-4000-8000-000000000000."])
async def test_a_badly_formed_token_is_a_401(fresh_client, route, token):
    r = await fresh_client.post(f"/api/v1/{route}", json={"refresh_token": token})
    assert (r.status_code, r.json()["error"]["code"]) == (401, "refresh_invalid")


@pytest.mark.parametrize("route", ["refresh", "logout"])
async def test_a_live_token_with_an_oversized_secret_is_a_401(fresh_client, person, route):
    token = (await _login(fresh_client)).json()["refresh_token"]
    r = await fresh_client.post(f"/api/v1/{route}", json={"refresh_token": token.split(".")[0] + "." + "x" * 5000})
    assert (r.status_code, r.json()["error"]["code"]) == (401, "refresh_invalid")


async def test_an_oversized_password_is_a_wrong_password(fresh_client, person):
    r = await _login(fresh_client, password="x" * 5000)
    assert (r.status_code, r.json()["error"]["code"]) == (401, "invalid_credentials")


@pytest.mark.parametrize("what", ["password", "disabled"])
@pytest.mark.parametrize("way", ["sign in", "change password"])
async def test_a_password_checked_just_before_a_reset_is_no_use_after_it(fresh_client, session_factory, person, monkeypatch, way, what):
    """The reset, or the switch-off, finishes between the password check and the lock."""
    from app.services.token_service import TokenService

    access = (await _login(fresh_client)).json()["access_token"]
    real, calls = TokenService.lock_user, []

    async def lock_user(self, user_id):
        if not calls:
            calls.append(1)
            async with session_factory() as other:
                if what == "password":
                    await other.execute(update(Credential).values(password_hash="set by the reset"))
                else:
                    await other.execute(update(User).values(is_active=False))
                await other.commit()
        return await real(self, user_id)

    monkeypatch.setattr(TokenService, "lock_user", lock_user)
    if way == "sign in":
        r = await _login(fresh_client)
    else:
        r = await fresh_client.post("/api/v1/change-password", json={"current_password": PASSWORD, "new_password": "AnotherPass1!"},
                                    headers={"Authorization": f"Bearer {access}"})
    assert (r.status_code, r.json()["error"]["code"]) == (401, "invalid_credentials" if way == "sign in" else "invalid_password")
    async with session_factory() as s:
        stored = await s.scalar(select(Credential.password_hash))
        assert (stored == "set by the reset") is (what == "password")


@pytest.mark.parametrize("meanwhile", ["nothing", "reset", "change", "switched off", "no password left"])
async def test_an_address_change_under_way_ends_with_a_new_password(fresh_client, session_factory, person, monkeypatch, meanwhile):
    """The same rule as for a sign-in under way."""
    from app.services.email_service import EmailService

    sent = {}

    async def mail(self, to, otp):
        sent[to] = otp

    monkeypatch.setattr(EmailService, "send_email_change_email", mail)
    monkeypatch.setattr(EmailService, "send_password_reset_email", mail)
    api, new = "/api/v1", "new-address@example.com"
    login = (await fresh_client.post(f"{api}/login", json={"email": EMAIL, "password": PASSWORD})).json()
    headers = {"Authorization": f"Bearer {login['access_token']}"}
    r = await fresh_client.post(f"{api}/change-email/request", headers=headers, json={"new_email": new, "current_password": PASSWORD})
    assert r.status_code == 200, r.text
    if meanwhile == "reset":
        await fresh_client.post(f"{api}/password-reset/request", json={"email": EMAIL})
        r = await fresh_client.post(f"{api}/password-reset/confirm", json={"email": EMAIL, "otp": sent[EMAIL], "new_password": "AnotherPass1!"})
    elif meanwhile == "change":
        r = await fresh_client.post(f"{api}/change-password", headers=headers,
                                    json={"current_password": PASSWORD, "new_password": "AnotherPass1!"})
    elif meanwhile == "switched off":
        await _set(session_factory, User, person["user"], False)
    elif meanwhile == "no password left":
        async with session_factory() as s:
            await s.delete((await s.execute(select(Credential))).scalar_one())
            await s.commit()
    assert r.status_code == 200, r.text
    r = await fresh_client.post(f"{api}/change-email/confirm", json={"new_email": new, "otp": sent[new]})
    async with session_factory() as s:
        address = await s.scalar(select(User.email).where(User.id == person["user"]))
    if meanwhile == "nothing":
        assert r.status_code == 200 and address == new
    else:
        assert address == EMAIL
        assert r.status_code == 422 and r.json()["error"]["code"] == "email_change_invalid"


@pytest.mark.parametrize("meanwhile", [{"normalized_email": "new-address@example.com"}, {"is_active": False}], ids=["moved", "switched off"])
async def test_a_reset_code_is_for_the_address_it_was_sent_to(fresh_client, session_factory, person, monkeypatch, meanwhile):
    """The person is looked at again once locked: the account may have changed while the new password was being hashed."""
    from app.services.email_service import EmailService
    from app.services.token_service import TokenService

    sent, real = {}, TokenService.lock_user

    async def mail(self, to, otp):
        sent[to] = otp

    async def changed_meanwhile(self, user_id, **kwargs):
        async with session_factory() as s:
            await s.execute(update(User).where(User.id == user_id).values(**meanwhile))
            await s.commit()
        return await real(self, user_id, **kwargs)

    monkeypatch.setattr(EmailService, "send_password_reset_email", mail)
    await fresh_client.post("/api/v1/password-reset/request", json={"email": EMAIL})
    monkeypatch.setattr(TokenService, "lock_user", changed_meanwhile)
    r = await fresh_client.post("/api/v1/password-reset/confirm", json={"email": EMAIL, "otp": sent[EMAIL], "new_password": "AnotherPass1!"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "user_not_found"
    async with session_factory() as s:
        credential = (await s.execute(select(Credential))).scalar_one()
        assert verify_password(PASSWORD, credential.password_hash)
