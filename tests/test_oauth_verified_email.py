"""CR-208 certification F1: no OAuth sign-in links or creates an account on an email the provider has not
verified (owner ruling 2026-10-16, verified email always).

Verified means the provider's userinfo says literal boolean `true`. Anything else (missing flag, the string
"false", boolean false) answers 202 verification_required and emails a one-time code; POST /oauth/verify
with that code completes the sign-in. An identity already linked signs in directly.

The reproduction drives the REAL provider parsing (BaseOAuthProvider.fetch_user_info) and the real callback
route; only the provider's HTTP client is faked.
"""
from __future__ import annotations

import json

import pytest
from sqlalchemy import select

from app.models import Credential, ExternalIdentity, Membership, Organization, User
from app.models.enums import ExternalProvider, Role
from app.security.hashing import hash_password
from app.services import oauth_providers
from app.services.identity_link_service import IdentityLinkService
from app.services.oauth_providers import GoogleProvider
from app.core.config import get_settings
from app.core.exceptions import AuthError

VICTIM = "victim@example.com"
ATTACKER_SUB = "attacker-sub-1"
CALLBACK = "/api/v1/oauth/google/callback"
VERIFY = "/api/v1/oauth/verify"


@pytest.fixture(autouse=True)
def welcome_offline(monkeypatch):
    """Stripe is replaced at its gateway seam; any accidental real socket fails closed.

    Shared by the three BRIEF-183 witness modules, not an SDK/network-response mock.
    """
    import socket
    from app.services.stripe_gateway import StripeGateway
    from tests.test_billing import FakeStripeGateway

    gateway = FakeStripeGateway(get_settings())
    for name in ("create_customer", "create_checkout_session", "retrieve_subscription", "list_subscriptions", "list_open_checkout_sessions", "create_portal_session", "construct_event"):
        method = getattr(gateway, name)
        monkeypatch.setattr(StripeGateway, name, lambda self, *args, _method=method, **kwargs: _method(*args, **kwargs))

    def loopback_only(method):
        def guarded(sock, address, *args, **kwargs):
            # Windows socketpair uses loopback TCP for asyncio's self-pipe.
            # Permit numeric loopback only, without resolving external hostnames.
            if isinstance(address, tuple) and address and address[0] in ("127.0.0.1", "::1"):
                return method(sock, address, *args, **kwargs)
            raise AssertionError("BRIEF-183 witness attempted a real network connection")

        return guarded

    monkeypatch.setattr(socket.socket, "connect", loopback_only(socket.socket.connect))
    monkeypatch.setattr(socket.socket, "connect_ex", loopback_only(socket.socket.connect_ex))
    yield gateway


class FakeResp:
    def __init__(self, data):
        self._data = data

    def raise_for_status(self):
        return None

    def json(self):
        return self._data


@pytest.fixture()
def userinfo(monkeypatch):
    """Set what the provider's userinfo endpoint answers; everything else in the provider is real."""
    answer: dict = {}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def fetch_token(self, *args, **kwargs):
            return {"access_token": "at"}

        async def get(self, url):
            assert url in ("https://openidconnect.googleapis.com/v1/userinfo", "https://graph.microsoft.com/oidc/userinfo"), "Prefill must not add Graph /me or another lookup"
            return FakeResp(dict(answer))

        async def aclose(self):
            return None

    monkeypatch.setattr(oauth_providers, "AsyncOAuth2Client", FakeClient)
    return answer


async def _victim(db_session, *, verified=True, password=True):
    user = User(email=VICTIM, normalized_email=VICTIM, is_verified=verified)
    org = Organization(name="Victim Org", slug="victim-org")
    db_session.add_all([user, org])
    await db_session.flush()
    db_session.add(Membership(user_id=user.id, org_id=org.id, role=Role.ADMIN))
    if password:
        db_session.add(Credential(user_id=user.id, password_hash=hash_password("VictimPass1!")))
    await db_session.commit()
    return user


async def _callback(client, fake_redis, state="st-1"):
    fake_redis.store[f"oauth:state:{state}"] = json.dumps({"code_verifier": "v", "redirect_uri": "http://cb"})
    return await client.post(CALLBACK, json={"code": "c", "state": state})


async def _links(db_session, sub=ATTACKER_SUB):
    return (await db_session.execute(select(ExternalIdentity).where(ExternalIdentity.provider_user_id == sub))).scalars().all()


# --- provider parsing --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "data, verified",
    [
        ({"sub": "s", "email": VICTIM}, False),  # missing flag
        ({"sub": "s", "email": VICTIM, "email_verified": "false"}, False),
        ({"sub": "s", "email": VICTIM, "email_verified": "true"}, False),  # a string is not the boolean
        ({"sub": "s", "email": VICTIM, "email_verified": 1}, False),
        ({"sub": "s", "email": VICTIM, "email_verified": False}, False),
        ({"sub": "s", "email": VICTIM, "email_verified": True}, False),  # Google does not run this mailbox
        ({"sub": "s", "email": VICTIM, "email_verified": True, "hd": "example.com"}, True),
    ],
)
async def test_email_verified_is_true_only_for_literal_boolean_true(userinfo, data, verified):
    userinfo.update(data)
    info = await GoogleProvider(get_settings()).fetch_user_info({})
    assert info.email_verified is verified


@pytest.mark.parametrize(
    "data",
    [{"sub": "s"}, {"sub": "s", "email": None}, {"sub": "s", "email": ""}, {"sub": "s", "userPrincipalName": "u@tenant.onmicrosoft.com"}],
)
async def test_a_missing_email_is_missing_never_the_string_none_or_the_upn(userinfo, data):
    userinfo.update(data)
    info = await GoogleProvider(get_settings()).fetch_user_info({})
    assert info.email is None


# --- the takeover reproduction ------------------------------------------------------------------------------


@pytest.mark.parametrize("flag", [{}, {"email_verified": "false"}, {"email_verified": False}])
async def test_unverified_email_gets_a_code_not_the_victims_account(client, db_session, fake_redis, userinfo, sent_otps, flag):
    victim = await _victim(db_session)
    userinfo.update({"sub": ATTACKER_SUB, "email": VICTIM, "name": "Mallory", **flag})

    r = await _callback(client, fake_redis)

    assert r.status_code == 202, r.text
    body = r.json()
    assert body["status"] == "verification_required"
    assert body["pending_id"]
    assert body["email_hint"] == "v•••@example.com"
    assert "access_token" not in body and "refresh_token" not in body
    assert await _links(db_session) == []  # nothing linked
    await db_session.refresh(victim)
    cred = (await db_session.execute(select(Credential).where(Credential.user_id == victim.id))).scalar_one_or_none()
    assert cred is not None  # victim untouched
    assert len(sent_otps) == 1  # the code went to the address, not to the caller


async def test_unverified_email_for_an_unknown_address_creates_nobody(client, db_session, fake_redis, userinfo, sent_otps):
    userinfo.update({"sub": ATTACKER_SUB, "email": "nobody@example.com"})
    r = await _callback(client, fake_redis)
    assert r.status_code == 202
    assert (await db_session.execute(select(User))).scalars().all() == []


async def test_missing_email_is_refused(client, db_session, fake_redis, userinfo, sent_otps):
    userinfo.update({"sub": ATTACKER_SUB, "email_verified": True})
    r = await _callback(client, fake_redis)
    assert r.status_code == 401
    assert sent_otps == []


async def test_literal_true_signs_in_directly(client, db_session, fake_redis, userinfo, sent_otps):
    victim = await _victim(db_session)
    userinfo.update({"sub": "google-sub-real", "email": VICTIM, "email_verified": True, "hd": "example.com"})
    r = await _callback(client, fake_redis)
    assert r.status_code == 200, r.text
    assert r.json()["access_token"]
    links = await _links(db_session, "google-sub-real")
    assert [link.user_id for link in links] == [victim.id]
    assert sent_otps == []


async def test_already_linked_identity_signs_in_without_a_code(client, db_session, fake_redis, userinfo, sent_otps):
    victim = await _victim(db_session)
    db_session.add(ExternalIdentity(user_id=victim.id, provider=ExternalProvider.GOOGLE, provider_user_id="linked-sub", email=VICTIM))
    await db_session.commit()
    userinfo.update({"sub": "linked-sub", "email": VICTIM})  # no flag
    r = await _callback(client, fake_redis)
    assert r.status_code == 200, r.text
    assert r.json()["access_token"]
    assert sent_otps == []


# --- POST /oauth/verify -------------------------------------------------------------------------------------


async def _pending(client, db_session, fake_redis, userinfo, sent_otps, *, victim=True):
    if victim:
        await _victim(db_session, verified=False)
    userinfo.update({"sub": ATTACKER_SUB, "email": VICTIM, "name": "Owner"})
    r = await _callback(client, fake_redis)
    assert r.status_code == 202, r.text
    return r.json()["pending_id"], sent_otps[-1]


def _wrong(otp: str) -> str:
    return "0" * len(otp) if otp != "0" * len(otp) else "1" * len(otp)


async def test_correct_code_joins_the_existing_account_and_issues_tokens(client, db_session, fake_redis, userinfo, sent_otps):
    pending_id, otp = await _pending(client, db_session, fake_redis, userinfo, sent_otps)
    r = await client.post(VERIFY, json={"pending_id": pending_id, "otp": otp})
    assert r.status_code == 200, r.text
    assert r.json()["access_token"] and r.json()["refresh_token"]
    user = (await db_session.execute(select(User).where(User.normalized_email == VICTIM))).scalar_one()
    await db_session.refresh(user)
    assert user.is_verified is True
    assert [link.user_id for link in await _links(db_session)] == [user.id]


async def test_correct_code_for_a_new_address_creates_a_verified_user(client, db_session, fake_redis, userinfo, sent_otps):
    pending_id, otp = await _pending(client, db_session, fake_redis, userinfo, sent_otps, victim=False)
    r = await client.post(VERIFY, json={"pending_id": pending_id, "otp": otp})
    assert r.status_code == 200, r.text
    user = (await db_session.execute(select(User).where(User.normalized_email == VICTIM))).scalar_one()
    assert user.is_verified is True


async def test_wrong_code_is_refused_and_links_nothing(client, db_session, fake_redis, userinfo, sent_otps):
    pending_id, otp = await _pending(client, db_session, fake_redis, userinfo, sent_otps)
    r = await client.post(VERIFY, json={"pending_id": pending_id, "otp": _wrong(otp)})
    assert r.status_code == 401
    assert "access_token" not in r.text
    assert await _links(db_session) == []


async def test_the_pending_id_alone_grants_nothing(client, db_session, fake_redis, userinfo, sent_otps):
    pending_id, _ = await _pending(client, db_session, fake_redis, userinfo, sent_otps)
    for body in ({"pending_id": pending_id, "otp": ""}, {"pending_id": pending_id}):
        r = await client.post(VERIFY, json=body)
        assert r.status_code in (401, 422)
    assert await _links(db_session) == []


async def test_expired_pending_sign_in_is_refused(client, db_session, fake_redis, userinfo, sent_otps):
    pending_id, otp = await _pending(client, db_session, fake_redis, userinfo, sent_otps)
    for key in [k for k in fake_redis.store if pending_id in k]:
        del fake_redis.store[key]  # what the 10-minute TTL does
    r = await client.post(VERIFY, json={"pending_id": pending_id, "otp": otp})
    assert r.status_code == 401
    assert await _links(db_session) == []


async def test_a_pending_id_is_single_use(client, db_session, fake_redis, userinfo, sent_otps):
    pending_id, otp = await _pending(client, db_session, fake_redis, userinfo, sent_otps)
    assert (await client.post(VERIFY, json={"pending_id": pending_id, "otp": otp})).status_code == 200
    r = await client.post(VERIFY, json={"pending_id": pending_id, "otp": otp})
    assert r.status_code == 401


async def test_the_sixth_attempt_is_refused_even_with_the_right_code(client, db_session, fake_redis, userinfo, sent_otps):
    pending_id, otp = await _pending(client, db_session, fake_redis, userinfo, sent_otps)
    for _ in range(5):
        assert (await client.post(VERIFY, json={"pending_id": pending_id, "otp": _wrong(otp)})).status_code == 401
    r = await client.post(VERIFY, json={"pending_id": pending_id, "otp": otp})
    assert r.status_code == 401
    assert await _links(db_session) == []


async def test_the_pending_store_carries_a_ten_minute_expiry(client, db_session, fake_redis, userinfo, sent_otps, monkeypatch):
    ttls: dict[str, int] = {}
    real_setex = fake_redis.setex

    async def setex(key, ttl, value):
        ttls[key] = ttl
        await real_setex(key, ttl, value)

    monkeypatch.setattr(fake_redis, "setex", setex)
    pending_id, _ = await _pending(client, db_session, fake_redis, userinfo, sent_otps)
    assert [ttl for key, ttl in ttls.items() if pending_id in key] == [600]


# --- belt and braces in the link service --------------------------------------------------------------------


async def test_link_service_refuses_to_attach_to_an_existing_account_without_a_verified_email(db_session):
    victim = await _victim(db_session)
    link = IdentityLinkService(db_session)
    with pytest.raises(AuthError):
        await link.find_or_create_user(ExternalProvider.GOOGLE, ATTACKER_SUB, VICTIM, "Mallory", email_verified=False)
    assert await _links(db_session) == []
    user = await link.find_or_create_user(ExternalProvider.GOOGLE, ATTACKER_SUB, VICTIM, "Owner", email_verified=True)
    assert user.id == victim.id


# --- BRIEF-008 Part 2: the four verification audit events, durable (read through a fresh session) ---------

import hashlib

from app.models import AuditEvent


async def _events(session_factory, action=None):
    async with session_factory() as s:
        q = select(AuditEvent)
        if action:
            q = q.where(AuditEvent.action == action)
        return (await s.execute(q)).scalars().all()


async def _no_secrets(session_factory, *secrets):
    for e in await _events(session_factory):
        blob = json.dumps(e.event_metadata)
        for secret in secrets:
            assert secret not in blob, f"{e.action} metadata carries a secret"


async def _fresh_pending(fresh_client, session_factory, fake_redis, userinfo, sent_otps, *, existing=True):
    if existing:
        async with session_factory() as s:
            user = User(email=VICTIM, normalized_email=VICTIM, is_verified=True)
            org = Organization(name="Victim Org", slug="victim-org-audit")
            s.add_all([user, org])
            await s.flush()
            s.add(Membership(user_id=user.id, org_id=org.id, role=Role.ADMIN))
            await s.commit()
    userinfo.update({"sub": ATTACKER_SUB, "email": VICTIM})
    r = await _callback(fresh_client, fake_redis)
    assert r.status_code == 202, r.text
    return r.json()["pending_id"], sent_otps[-1]


async def test_audit_code_sent_is_saved(fresh_client, session_factory, fake_redis, userinfo, sent_otps):
    pending_id, otp = await _fresh_pending(fresh_client, session_factory, fake_redis, userinfo, sent_otps)
    [e] = await _events(session_factory, "oauth_verification_sent")
    assert e.event_metadata["provider"] == "google"
    assert e.event_metadata["email_hash"] == hashlib.sha256(VICTIM.encode()).hexdigest()
    await _no_secrets(session_factory, pending_id, otp, VICTIM)


async def test_audit_wrong_code_is_saved_with_the_attempt_number(fresh_client, session_factory, fake_redis, userinfo, sent_otps):
    pending_id, otp = await _fresh_pending(fresh_client, session_factory, fake_redis, userinfo, sent_otps)
    for _ in range(2):
        assert (await fresh_client.post(VERIFY, json={"pending_id": pending_id, "otp": _wrong(otp)})).status_code == 401
    events = await _events(session_factory, "oauth_verification_failed")
    assert sorted(e.event_metadata["attempt"] for e in events) == [1, 2]
    await _no_secrets(session_factory, pending_id, otp, _wrong(otp))


async def test_audit_fifth_failure_is_saved_as_locked(fresh_client, session_factory, fake_redis, userinfo, sent_otps):
    pending_id, otp = await _fresh_pending(fresh_client, session_factory, fake_redis, userinfo, sent_otps)
    for _ in range(5):
        assert (await fresh_client.post(VERIFY, json={"pending_id": pending_id, "otp": _wrong(otp)})).status_code == 401
    assert len(await _events(session_factory, "oauth_verification_failed")) == 4
    [locked] = await _events(session_factory, "oauth_verification_locked")
    assert locked.event_metadata["attempt"] == 5
    await _no_secrets(session_factory, pending_id, otp)


@pytest.mark.parametrize("existing, outcome", [(True, "joined"), (False, "created")])
async def test_audit_completed_records_joined_or_created(fresh_client, session_factory, fake_redis, userinfo, sent_otps, existing, outcome):
    pending_id, otp = await _fresh_pending(fresh_client, session_factory, fake_redis, userinfo, sent_otps, existing=existing)
    r = await fresh_client.post(VERIFY, json={"pending_id": pending_id, "otp": otp})
    assert r.status_code == 200, r.text
    [e] = await _events(session_factory, "oauth_verification_completed")
    assert e.event_metadata["outcome"] == outcome
    assert e.user_id is not None
    await _no_secrets(session_factory, pending_id, otp, r.json()["access_token"], r.json()["refresh_token"])


# BRIEF-183 U4: direct/linked and Redis pending flows, durable prefill and completed-choice isolation.
@pytest.mark.parametrize("verified", [True, False])
async def test_u4_drop_pending_prefill_hints_survive_fresh_requests(fresh_client, session_factory, fake_redis, userinfo, sent_otps, verified):
    userinfo.update({"sub": "prefill-sub", "email": "prefill@example.com", "email_verified": verified, "hd": "example.com",
                     "given_name": "Ada", "family_name": "Lovelace", "job_title": "Mathematician"})
    r = await _callback(fresh_client, fake_redis)
    if not verified:
        assert r.status_code == 202, r.text
        pid = r.json()["pending_id"]
        # Poison the provider after callback. Verify must use server-side pending data, not fetch again.
        userinfo.clear()
        r = await fresh_client.post(VERIFY, json={"pending_id": pid, "otp": sent_otps[-1], "first_name": "Forged", "profile_completed": True})
        # Verify rejects forged profile fields; retry with only the allowed code fields.
        assert r.status_code == 422, r.text
        r = await fresh_client.post(VERIFY, json={"pending_id": pid, "otp": sent_otps[-1]})
    assert r.status_code == 200, r.text
    async with session_factory() as fresh:
        row = (await fresh.execute(select(User).where(User.normalized_email == "prefill@example.com"))).scalar_one()
        assert (row.first_name, row.last_name, row.role) == ("Ada", "Lovelace", "Mathematician")
        assert row.profile_completed is False
        assert row.company_name is None and row.country is None


@pytest.mark.parametrize("completed", [False, True])
@pytest.mark.parametrize("linked", [False, True])
async def test_u4_overwrite_completed_profile_and_fill_only_unset_fields(client, db_session, fake_redis, userinfo, sent_otps, completed, linked):
    row = await _victim(db_session)
    row.first_name, row.last_name, row.role = "Chosen", None, "Chosen role"
    row.company_name, row.country, row.phone = "Chosen company", "NZ", "+64211234567"
    row.github_url, row.linkedin_url = "https://github.com/chosen", "https://linkedin.com/in/chosen"
    row.profile_completed = completed
    if linked:
        db_session.add(ExternalIdentity(user_id=row.id, provider=ExternalProvider.GOOGLE, provider_user_id="repeat-sub", email=VICTIM))
    await db_session.commit()
    userinfo.update({"sub": "repeat-sub", "email": VICTIM, "email_verified": False,
                     "given_name": "Overwrite", "family_name": "Hint surname", "job_title": "Overwrite role"})
    r = await _callback(client, fake_redis)
    if not linked:
        assert r.status_code == 202, r.text
        r = await client.post(VERIFY, json={"pending_id": r.json()["pending_id"], "otp": sent_otps[-1]})
    assert r.status_code == 200, r.text
    await db_session.refresh(row)
    assert (row.first_name, row.role, row.profile_completed) == ("Chosen", "Chosen role", completed)
    assert row.last_name == (None if completed else "Hint surname")
    assert (row.company_name, row.country, row.phone, row.github_url, row.linkedin_url) == ("Chosen company", "NZ", "+64211234567", "https://github.com/chosen", "https://linkedin.com/in/chosen")


@pytest.mark.parametrize("hints", [
    {"given_name": 7, "family_name": [], "job_title": {}},
    {"given_name": "x" * 81, "family_name": "x" * 81, "job_title": "x" * 121},
    {"given_name": "X\nY", "family_name": "X\x00Y", "job_title": "X\tY"},
])
async def test_u4_invalid_prefill_never_blocks_login_or_completes_profile(client, db_session, fake_redis, userinfo, hints):
    userinfo.update({"sub": "bad-hint-sub", "email": "bad-hint@example.com", "email_verified": True, "hd": "example.com", **hints})
    r = await _callback(client, fake_redis)
    assert r.status_code == 200, r.text
    row = (await db_session.execute(select(User).where(User.normalized_email == "bad-hint@example.com"))).scalar_one()
    assert (row.first_name, row.last_name, row.role, row.profile_completed) == (None, None, None, False)
