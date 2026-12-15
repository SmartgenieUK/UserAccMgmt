"""A first sign-in or sign-up never fails because another account's org already has the same name.

Live, 2026-12-13: two accounts both named "SmartGenie Test" -> the second sign-in's personal org took the same
slug and hit the unique index on organizations.slug (IntegrityError, 500). Each person gets their own org,
keeping the readable name; only the slug is made unique.

Sign-in (the OAuth callback) takes no org name (OAuthCallbackRequest: code, state, redirect_uri), so the only
sign-in clash is two equal display names. Registration can clash on either a display name or an org name.
"""
from __future__ import annotations

import pytest
from sqlalchemy import select

from app.models import Organization
from tests.test_platform_operator import env  # noqa: F401  (the Entra sign-in fixture)


def _assert_separate(orgs: list[dict], name: str) -> None:
    assert len({o["id"] for o in orgs}) == 2
    assert [o["name"] for o in orgs] == [name, name]
    assert len({o["slug"] for o in orgs}) == 2


async def _register_two(client, db_session, emails, name: str, **fields) -> list[dict]:
    for email in emails:
        res = await client.post("/api/v1/register", json={"email": email, "password": "StrongPass1!", **fields})
        assert res.status_code == 201, res.text
    orgs = (await db_session.execute(select(Organization).where(Organization.name == name))).scalars().all()
    return [{"id": o.id, "name": o.name, "slug": o.slug} for o in orgs]


@pytest.mark.asyncio
async def test_two_sign_ins_with_the_same_display_name_each_get_their_own_org(client, env):  # noqa: F811
    first = await env.oauth_signup("oid-one", "one@example.com", name="SmartGenie Test")
    second = await env.oauth_signup("oid-two", "two@example.com", name="SmartGenie Test")  # was a 500
    _assert_separate([first["orgs"][0], second["orgs"][0]], "SmartGenie Test's Org")
    assert first["orgs"][0]["slug"] == "smartgenie-test-s-org"  # the first keeps the plain slug
    assert second["orgs"][0]["slug"].startswith("smartgenie-test-s-org-")


@pytest.mark.asyncio
async def test_two_registrations_with_the_same_org_name_both_succeed(client, db_session, sent_otps):
    orgs = await _register_two(client, db_session, ("a@example.com", "b@example.com"), "Acme", org_name="Acme")
    _assert_separate(orgs, "Acme")


@pytest.mark.asyncio
async def test_two_registrations_with_the_same_display_name_both_succeed(client, db_session, sent_otps):
    orgs = await _register_two(
        client, db_session, ("c@example.com", "d@example.com"), "Pat Lee's Org", display_name="Pat Lee"
    )
    _assert_separate(orgs, "Pat Lee's Org")
