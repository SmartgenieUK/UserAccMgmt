"""Renewing a login for a chosen workspace: POST /refresh with an optional org_id.

`fresh_client` gives every request its own session, closed without committing, as in production. So a
refusal that revoked the old refresh token would show up here as a token that no longer renews.
"""
from __future__ import annotations

import uuid
from datetime import timedelta

import jwt
import pytest
from sqlalchemy import delete, select

from app.core.config import get_settings
from app.main import app
from app.models import Membership, Organization, Role, User
from app.security.csrf import create_csrf_token
from app.security.permissions import resolve_scopes
from app.utils.time import utcnow

EMAIL = "two-orgs@example.com"
PASSWORD = "StrongPass1!"


def _claims(response) -> dict:
    assert response.status_code == 200, response.text
    return jwt.decode(response.json()["access_token"], options={"verify_signature": False})


@pytest.fixture()
async def world(fresh_client, session_factory, sent_otps):
    """One person, admin of their first workspace and read-only in a second; a third they do not belong to."""
    client = fresh_client
    r = await client.post("/api/v1/register", json={"email": EMAIL, "password": PASSWORD})
    assert r.status_code == 201, r.text
    r = await client.post("/api/v1/verify-email", json={"email": EMAIL, "otp": sent_otps[0]})
    assert r.status_code == 200, r.text
    async with session_factory() as s:
        user = (await s.execute(select(User).where(User.normalized_email == EMAIL))).scalar_one()
        first = (await s.execute(select(Membership.org_id).where(Membership.user_id == user.id))).scalar_one()
        second, other = Organization(name="Second", slug="second"), Organization(name="Other", slug="other")
        s.add_all([second, other])
        await s.flush()
        s.add(Membership(user_id=user.id, org_id=second.id, role=Role.READONLY, created_at=utcnow() + timedelta(minutes=1)))
        # Someone else runs the third one, so only the "is it THIS person" check can refuse it.
        stranger = User(email="stranger@example.com", normalized_email="stranger@example.com", is_verified=True)
        s.add(stranger)
        await s.flush()
        s.add(Membership(user_id=stranger.id, org_id=other.id, role=Role.ADMIN))
        await s.commit()
        ids = {"user": user.id, "first": str(first), "second": str(second.id), "other": str(other.id)}
    login = await client.post("/api/v1/login", json={"email": EMAIL, "password": PASSWORD})
    assert login.status_code == 200, login.text
    return client, ids, login.json()["refresh_token"]


async def _renew(client, token, **body):
    return await client.post("/api/v1/refresh", json={"refresh_token": token, **body})


async def test_a_chosen_workspace_gives_its_org_role_and_scopes(world):
    client, ids, token = world
    claims = _claims(await _renew(client, token, org_id=ids["second"]))
    assert (claims["org_id"], claims["role"]) == (ids["second"], Role.READONLY.value)
    assert sorted(claims["scopes"]) == sorted(resolve_scopes(Role.READONLY))
    assert claims["sub"] == str(ids["user"])


@pytest.mark.parametrize("body", [{}, {"org_id": None}], ids=["absent", "null"])
async def test_without_a_choice_it_is_still_the_oldest_workspace(world, body):
    client, ids, token = world
    chosen = await _renew(client, token, org_id=ids["second"])
    assert chosen.status_code == 200, chosen.text
    claims = _claims(await _renew(client, chosen.json()["refresh_token"], **body))
    assert (claims["org_id"], claims["role"]) == (ids["first"], Role.ADMIN.value)


async def test_a_workspace_the_person_is_not_in_is_refused_and_the_token_survives(world):
    client, ids, token = world
    for org_id in (ids["other"], str(uuid.uuid4())):  # a real one and one that does not exist look the same
        r = await _renew(client, token, org_id=org_id)
        assert (r.status_code, r.json()["error"]["code"]) == (401, "org_membership_missing")
    assert _claims(await _renew(client, token))["org_id"] == ids["first"]


@pytest.mark.parametrize("bad", ["", "not-a-uuid", 7, ["x"]])
async def test_a_malformed_id_is_a_422_and_the_token_survives(world, bad):
    client, ids, token = world
    r = await _renew(client, token, org_id=bad)
    assert r.status_code == 422, r.text
    assert _claims(await _renew(client, token))["org_id"] == ids["first"]


async def test_a_membership_removed_since_sign_in_is_refused(world, session_factory):
    client, ids, token = world
    renewed = await _renew(client, token, org_id=ids["second"])
    assert renewed.status_code == 200, renewed.text
    async with session_factory() as s:
        await s.execute(delete(Membership).where(Membership.org_id == uuid.UUID(ids["second"])))
        await s.commit()
    r = await _renew(client, renewed.json()["refresh_token"], org_id=ids["second"])
    assert (r.status_code, r.json()["error"]["code"]) == (401, "org_membership_missing")
    assert _claims(await _renew(client, renewed.json()["refresh_token"]))["org_id"] == ids["first"]  # not signed out


async def test_a_used_token_is_refused_with_or_without_a_choice(world):
    client, ids, token = world
    assert (await _renew(client, token, org_id=ids["second"])).status_code == 200
    for body in ({}, {"org_id": ids["second"]}):
        r = await _renew(client, token, **body)
        assert (r.status_code, r.json()["error"]["code"]) == (401, "refresh_expired")


async def test_cookie_sign_in_can_choose_a_workspace_too(world):
    client, ids, token = world
    base = app.dependency_overrides.get(get_settings, get_settings)()
    settings = base.model_copy(update={"USE_COOKIE_AUTH": True})
    app.dependency_overrides[get_settings] = lambda: settings
    csrf = create_csrf_token(settings)
    client.cookies.set(settings.COOKIE_NAME_REFRESH, token)
    client.cookies.set(settings.COOKIE_NAME_CSRF, csrf)
    r = await client.post("/api/v1/refresh", json={"org_id": ids["second"]}, headers={"X-CSRF-Token": csrf})
    assert _claims(r)["org_id"] == ids["second"]
