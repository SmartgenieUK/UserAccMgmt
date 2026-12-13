"""A first sign-in or sign-up never fails because another account's org already has the same name.

Live, 2026-12-13: two accounts both named "SmartGenie Test" -> the second sign-in's personal org took the same
slug and hit the unique index on organizations.slug (IntegrityError, 500). Each person gets their own org,
keeping the readable name; only the slug is made unique.
"""
from __future__ import annotations

import pytest
from sqlalchemy import select

from app.models import Membership, Organization, User
from app.services.identity_link_service import IdentityLinkService


async def _user(db_session, email, display_name):
    user = User(email=email, normalized_email=email, display_name=display_name)
    db_session.add(user)
    await db_session.flush()
    return user


async def _org_of(db_session, user):
    return (await db_session.execute(
        select(Organization).join(Membership).where(Membership.user_id == user.id))).scalar_one()


@pytest.mark.asyncio
async def test_two_sign_ins_with_the_same_display_name_each_get_their_own_org(db_session):
    first = await _user(db_session, "one@example.com", "SmartGenie Test")
    second = await _user(db_session, "two@example.com", "SmartGenie Test")
    service = IdentityLinkService(db_session)
    await service._ensure_personal_org(first)
    await service._ensure_personal_org(second)  # raised IntegrityError on ix_organizations_slug
    a, b = await _org_of(db_session, first), await _org_of(db_session, second)
    assert a.id != b.id
    assert a.name == b.name == "SmartGenie Test's Org"
    assert a.slug == "smartgenie-test-s-org"  # the first keeps the plain slug
    assert b.slug != a.slug and b.slug.startswith("smartgenie-test-s-org-")


@pytest.mark.asyncio
async def test_two_registrations_with_the_same_org_name_both_succeed(client, db_session, sent_otps):
    for email in ("a@example.com", "b@example.com"):
        res = await client.post("/api/v1/register", json={"email": email, "password": "StrongPass1!", "org_name": "Acme"})
        assert res.status_code == 201, res.text
    orgs = (await db_session.execute(select(Organization).where(Organization.name == "Acme"))).scalars().all()
    assert len(orgs) == 2 and len({o.slug for o in orgs}) == 2
