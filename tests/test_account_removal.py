"""BRIEF-312 / CR-254: RED-first witnesses for the fixed removal contract.

Only synthetic data, the existing SQLite fixtures, and in-process transports are
used. No active_operator override is installed. Mutation variants are opt-in;
their normal witness runs first, and only its named behavioral assertion counts
as a kill (never a missing capability, import failure, or provider exception).
"""
from __future__ import annotations

import ast
import asyncio
import copy
import hashlib
import hmac
import importlib
import importlib.util
import inspect
import io
import json
import logging
import os
from pathlib import Path
import textwrap
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs

import httpx
import pytest
import sqlalchemy as sa
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db.base import Base
from app.main import app
from app.models import (
    Application, AuditEvent, Credential, ExternalIdentity, ExternalProvider,
    Invitation, Membership, Organization, Plan, RefreshToken, Role, StripeEvent,
    Subscription, User, VerificationToken, VerificationTokenType,
)
from app.security.jwt import create_access_token, create_client_access_token
from app.services.stripe_gateway import StripeGateway, get_stripe_gateway


ROOT = "/api/v1/admin/account-removals"
TENANT = "31200000-0000-4000-8000-000000000001"
ISSUER = "removal-test.onmicrosoft.com"
GRAPH_SECRET = "synthetic-graph-secret-BRIEF312"
GRAPH_TOKEN = "synthetic-graph-access-token-BRIEF312"
PROOF_KEY = "synthetic-only-completion-key-312-" * 2
STAGES = ("prepare", "uam_delete", "entra_delete", "core_erase")
SELECTORS = (
    "user_id", "org_id", "email", "normalized_email", "stripe_customer_id",
    "entra_tenant_id", "scope_snapshot", "entra_objects",
)
RECEIPT_KEYS = {
    "operation_id", "product", "state", "created_at", "preview_expires_at",
    "completed_at", "steps", "next",
}
SNAPSHOT_KEYS = {
    "user_updated_at", "user_is_active", "user_is_verified", "org_name",
    "org_is_active", "memberships", "subscriptions", "external_links", "application_ids",
}


def _capability():
    spec = importlib.util.find_spec("app.services.removal_service")
    assert spec is not None, "BRIEF-312 removal_service capability is required"
    spec = importlib.util.find_spec("app.models.account_removal")
    assert spec is not None, "BRIEF-312 durable account-removal model is required"
    service = importlib.import_module("app.services.removal_service")
    model = importlib.import_module("app.models.account_removal")
    assert hasattr(service, "RemovalService"), "RemovalService is required"
    assert hasattr(model, "AccountRemovalOperation"), "AccountRemovalOperation is required"
    return model.AccountRemovalOperation


def _variants(*mutations):
    return pytest.mark.parametrize(
        "mutation",
        [None] + [pytest.param(m, id=m, marks=pytest.mark.skipif(
            os.getenv("REMOVAL_MUTATIONS") != "1", reason="set REMOVAL_MUTATIONS=1"
        )) for m in mutations],
        ids=lambda m: "baseline" if m is None else m,
    )


def _id(label):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "BRIEF-312-synthetic/" + label))


def _utc(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def _stamp(value=None):
    return (value or datetime.now(timezone.utc)).isoformat().replace("+00:00", "Z")


def _expect(response, status):
    assert response.status_code == status, f"HTTP contract: expected {status}, got {response.status_code}: {response.text}"
    assert response.headers.get("cache-control") == "no-store", "removal answers must not be cached"
    return response.json()


def _refusal(response, reason, status=409, operation_id=None):
    expected = {"ok": False, "reason": reason}
    if operation_id is not None:
        expected["operation_id"] = operation_id
    assert _expect(response, status) == expected, f"refusal contract: {reason}"


class GraphStub:
    """Strict complete Graph/OAuth wire fake; unexpected origins cannot escape."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.objects = {}
        self.pages = None
        self.calls = []
        self.overrides = {}
        self.delete_keeps_object = False
        self.after_delete = None
        self.token_status = 200
        self.token_body = {"access_token": GRAPH_TOKEN, "token_type": "Bearer", "expires_in": 3600}

    def identity(self, object_id, email, issuer=ISSUER, sign_in_type="emailAddress", **extra):
        return {"id": object_id, "identities": [{
            "signInType": sign_in_type, "issuer": issuer, "issuerAssignedId": email,
        }], **extra}

    def handle(self, request):
        key = (request.method, request.url.path)
        self.calls.append((request.method, str(request.url)))
        if request.url.host == "login.microsoftonline.com":
            assert request.method == "POST"
            assert request.url.path == f"/{TENANT}/oauth2/v2.0/token", "Graph token tenant must be pinned"
            form = parse_qs(request.content.decode())
            assert form == {
                "grant_type": ["client_credentials"], "scope": ["https://graph.microsoft.com/.default"],
                "client_id": [_id("graph-app")], "client_secret": [GRAPH_SECRET],
            }, "Graph OAuth scope and credentials must be pinned"
            return httpx.Response(self.token_status, json=self.token_body)
        assert request.url.scheme == "https" and request.url.host == "graph.microsoft.com", "credential must never leave Graph origin"
        assert request.headers.get("authorization") == f"Bearer {GRAPH_TOKEN}"
        deadlines = request.extensions.get("timeout", {})
        assert deadlines and all(v is not None and 0 < v <= 10 for v in deadlines.values()), "Graph I/O must be bounded to 10 seconds"
        if key in self.overrides:
            value = self.overrides[key]
            if callable(value):
                value = value(request)
            if isinstance(value, Exception):
                raise value
            return value
        if request.url.path == "/v1.0/users":
            assert request.method == "GET", "directory scan is read-only"
            page = int(request.url.params.get("page", "0"))
            if self.pages is not None:
                assert page < len(self.pages), "pagination must terminate"
                return httpx.Response(200, json=self.pages[page])
            assert request.url.params.get("$select") == "id,identities"
            return httpx.Response(200, json={"value": list(self.objects.values())})
        prefix = "/v1.0/users/"
        assert request.url.path.startswith(prefix), "no deletedItems purge or product HTTP call"
        object_id = request.url.path[len(prefix):]
        assert str(uuid.UUID(object_id)) == object_id
        if request.method == "GET":
            return httpx.Response(200, json=self.objects[object_id]) if object_id in self.objects else httpx.Response(404)
        assert request.method == "DELETE"
        if not self.delete_keeps_object:
            self.objects.pop(object_id, None)
        if self.after_delete:
            self.after_delete(object_id)
        return httpx.Response(204)

    @property
    def mutations(self):
        return [c for c in self.calls if c[0] == "DELETE"]


class RemovalEnv:
    def __init__(self, client, sessions, redis, settings, graph, stripe):
        self.client, self.sessions, self.redis = client, sessions, redis
        self.settings, self.graph, self.stripe = settings, graph, stripe
        self.model = None

    async def reset(self, product="devgenie", inventory=False):
        self.model = _capability()
        self.graph.reset()
        self.replacement = None
        self.stripe.update(subscriptions=[], checkouts=[], error=None, calls=[], mutations=[])
        self.redis.store.clear()
        async with self.sessions() as session:
            for table in reversed(Base.metadata.sorted_tables):
                await session.execute(sa.delete(table))
            from app.models.plan import DEFAULT_PLANS
            session.add_all(Plan(**p) for p in DEFAULT_PLANS)
            await session.commit()
        self.product = product
        self.operator = await self.account("operator", product=None)
        self.target = await self.account("target", product=product, customer="cus_312_target")
        self.other = await self.account("other", product=product)
        self.settings = self.settings.model_copy(update={
            "PLATFORM_OPERATOR_USER_IDS": [self.operator["user_id"]],
            "REMOVAL_GRAPH_TENANT_ID": TENANT, "REMOVAL_GRAPH_CLIENT_ID": _id("graph-app"),
            "REMOVAL_GRAPH_CLIENT_SECRET": GRAPH_SECRET, "REMOVAL_GRAPH_IDENTITY_ISSUER": ISSUER,
            "REMOVAL_PRODUCT_PROOF_KEYS": {"devgenie": PROOF_KEY, "cloudgenie": PROOF_KEY},
            "ENTRA_TENANT_ID": TENANT,
        })
        self.headers = self.token(self.operator)
        self.object_ids = [_id("entra-1"), _id("entra-2")]
        for oid in self.object_ids:
            self.graph.objects[oid] = self.graph.identity(oid, self.target["email"])
        if inventory:
            await self.inventory()
        return self

    async def account(self, label, product="devgenie", customer=None, email=None):
        uid, oid = _id(label + "-user"), _id(label + "-org")
        email = email or f"{label}@removal.example"
        async with self.sessions() as session:
            session.add_all([
                User(id=uid, email=email, normalized_email=email.strip().lower(), is_verified=True, is_active=True),
                Organization(id=oid, name=label, slug=label, stripe_customer_id=customer),
                Membership(id=_id(label + "-membership"), user_id=uid, org_id=oid,
                           role=Role.ADMIN, products=[product] if product else []),
            ])
            await session.commit()
        return {"user_id": uid, "org_id": oid, "email": email}

    def token(self, who, scopes=None, client=False):
        if client:
            token, _ = create_client_access_token(self.settings, who["user_id"], who["org_id"], scopes or ["platform:admin"])
        else:
            token, _ = create_access_token(self.settings, who["user_id"], who["email"], "admin",
                                           who["org_id"], scopes if scopes is not None else ["platform:admin"])
        return {"Authorization": f"Bearer {token}"}

    async def inventory(self):
        t, b = self.target, self.other
        expires = datetime.now(timezone.utc) + timedelta(days=1)
        async with self.sessions() as session:
            plan = (await session.execute(sa.select(Plan).where(Plan.product == self.product, Plan.code == "lite"))).scalar_one()
            session.add(Subscription(id=_id("target-sub"), org_id=t["org_id"], product=self.product,
                                     plan_id=plan.id, status="cancelled", source="stripe",
                                     stripe_customer_id="cus_312_target", stripe_subscription_id="sub_312_terminal"))
            session.add(StripeEvent(event_id="evt_312_keep", type="customer.subscription.deleted"))
            for label, who in (("target", t), ("other", b)):
                session.add_all([
                    Credential(user_id=who["user_id"], password_hash="synthetic-password-hash"),
                    RefreshToken(id=_id(label + "-refresh"), user_id=who["user_id"], token_hash=label, expires_at=expires),
                    ExternalIdentity(id=_id(label + "-link"), user_id=who["user_id"],
                                     provider=ExternalProvider.ENTRA_EXTERNAL,
                                     provider_user_id=self.object_ids[0] if label == "target" else _id("other-entra"), email=who["email"]),
                    AuditEvent(id=_id(label + "-audit"), user_id=who["user_id"], org_id=who["org_id"],
                               action="synthetic", ip_address="192.0.2.12", user_agent="sentinel-agent", event_metadata={"email": who["email"]}),
                    VerificationToken(id=_id(label + "-verify"), user_id=who["user_id"], email=who["email"],
                                      token_type=VerificationTokenType.EMAIL_VERIFY, token_hash=label, expires_at=expires),
                    Invitation(id=_id(label + "-invite"), org_id=who["org_id"], inviter_user_id=who["user_id"],
                               email=who["email"], role=Role.MEMBER, token_hash=label, expires_at=expires),
                ])
            session.add_all([
                AuditEvent(id=_id("org-only-audit"), org_id=t["org_id"], action="org-only", ip_address="192.0.2.13",
                           user_agent="org-sentinel", event_metadata={"email": t["email"]}),
                AuditEvent(id=_id("user-only-audit"), user_id=t["user_id"], action="user-only"),
                AuditEvent(id=_id("cross-org-audit"), user_id=t["user_id"], org_id=b["org_id"], action="cross"),
                VerificationToken(id=_id("null-user-verify"), user_id=None, email="  TARGET@REMOVAL.EXAMPLE  ",
                                  token_type=VerificationTokenType.PASSWORD_RESET, token_hash="null", expires_at=expires),
                VerificationToken(id=_id("foreign-user-same-email"), user_id=b["user_id"], email=t["email"],
                                  token_type=VerificationTokenType.EMAIL_CHANGE, token_hash="foreign", expires_at=expires),
                Invitation(id=_id("inviter-only"), org_id=b["org_id"], inviter_user_id=t["user_id"],
                           email="unrelated@example.com", role=Role.MEMBER, token_hash="inviter", expires_at=expires),
                Invitation(id=_id("email-only"), org_id=b["org_id"], inviter_user_id=b["user_id"],
                           email="  TARGET@REMOVAL.EXAMPLE  ", role=Role.MEMBER, token_hash="email", expires_at=expires),
            ])
            # SQLAlchemy insertmanyvalues matches RETURNING sentinels before
            # UUIDType bind coercion; explicit fixture PKs must be UUID objects.
            for row in session.new:
                for column in sa.inspect(type(row)).primary_key:
                    value = getattr(row, column.key)
                    if isinstance(value, str) and isinstance(getattr(column.type, "impl", None), sa.Uuid):
                        setattr(row, column.key, uuid.UUID(value))
            await session.commit()

    async def snapshot(self, operations=True):
        async with self.sessions() as session:
            result = {}
            for table in Base.metadata.sorted_tables:
                if not operations and table is self.model.__table__:
                    continue
                rows = (await session.execute(sa.select(table))).mappings().all()
                result[table.name] = sorted(json.dumps(dict(row), default=str, sort_keys=True) for row in rows)
            return result

    async def operation(self, operation_id):
        async with self.sessions() as session:
            row = (await session.execute(sa.select(self.model.__table__).where(self.model.id == operation_id))).mappings().one_or_none()
            return dict(row) if row else None

    async def preview(self, **kwargs):
        return await self.client.post(ROOT + "/preview", headers=self.headers,
                                      json={"email": self.target["email"], "product": self.product, **kwargs})

    async def start(self):
        before = await self.snapshot(operations=False)
        data = _expect(await self.preview(), 201)
        assert set(data) == {"operation_id", "product", "state", "preview_expires_at", "target", "steps"}
        assert data["state"] == "preview" and data["product"] == self.product
        assert str(uuid.UUID(data["operation_id"])) == data["operation_id"]
        assert data["target"] == {
            "user_id": self.target["user_id"], "email": self.target["email"],
            "organisation": {"id": self.target["org_id"], "name": "target"}, "member_count": 1,
            "plan": "lite", "entra_tenant_id": TENANT, "entra_object_ids": sorted(self.object_ids),
        }, "preview must freeze the exact approved identity set"
        assert await self.snapshot(operations=False) == before, "preview must not change account or tokens"
        op = await self.operation(data["operation_id"])
        assert op is not None, "restart durability: preview must survive a new session"
        assert op["preview_expires_at"] - op["created_at"] == timedelta(minutes=15)
        assert set(op["scope_snapshot"]) == SNAPSHOT_KEYS
        assert [o["object_id"] for o in op["entra_objects"]] == sorted(self.object_ids)
        for obj in op["entra_objects"]:
            assert obj == {"object_id": obj["object_id"], "state": "pending", "outcome": None, "started_at": None, "finished_at": None}
        for stage in STAGES:
            assert data["steps"][stage] == {"state": "pending", "outcome": None, "started_at": None, "finished_at": None}
        return data["operation_id"]

    async def execute(self, operation_id, **kwargs):
        return await self.client.post(f"{ROOT}/{operation_id}/execute", headers=self.headers, json={}, **kwargs)

    async def status(self, operation_id):
        return await self.client.get(f"{ROOT}/{operation_id}", headers=self.headers)

    def proof(self, operation_id, body, proof_time=None, key=PROOF_KEY):
        proof_time = str(int(time.time()) if proof_time is None else proof_time)
        message = "\n".join((operation_id, body["product"], body["outcome"], body["finished_at"], proof_time))
        return {"X-Removal-Proof-Time": proof_time, "X-Removal-Proof": hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()}

    async def complete(self, operation_id, body=None, proof=True, headers=None):
        body = body or {"product": self.product, "outcome": "erased_verified", "finished_at": _stamp()}
        actual = {**self.headers, **(self.proof(operation_id, body) if proof else {}), **(headers or {})}
        return await self.client.post(f"{ROOT}/{operation_id}/core-completion", headers=actual, json=body)

    async def awaiting_core(self, operation_id):
        data = _expect(await self.execute(operation_id), 200)
        assert data["state"] == "running" and data["next"] == "core_erase", "only core may certify its erasure"
        assert set(data) == RECEIPT_KEYS | {"target", "prepared_at"}
        assert data["target"] == {k: self.target[k] for k in ("user_id", "org_id")}, "same-email replacement: frozen UAM selectors must not change"
        assert data["prepared_at"] == data["steps"]["prepare"]["finished_at"]
        for stage, outcome in zip(STAGES[:3], ("deactivated_tokens_revoked", "deleted_verified", "confirmed_absent")):
            assert data["steps"][stage]["state"] == "done"
            assert data["steps"][stage]["outcome"] == outcome
        assert data["steps"]["core_erase"]["state"] == "pending"
        return data


@pytest.fixture()
def removal_env(fresh_client, session_factory, fake_redis, rsa_keypair, monkeypatch):
    private, _ = rsa_keypair
    settings = get_settings().model_copy(update={
        "JWT_ALGORITHM": "RS256", "JWT_PRIVATE_KEY_PEM": private.decode(), "JWT_KID": "removal-test-312",
        "JWT_ISSUER": "https://uam.synthetic.example", "JWT_AUDIENCE": "uam",
        "DEVGENIE_SERVICE_SECRET": "synthetic-entitlement-secret-312",
    })
    graph, stripe = GraphStub(), {}
    env = RemovalEnv(fresh_client, session_factory, fake_redis, settings, graph, stripe)
    app.dependency_overrides[get_settings] = lambda: env.settings

    def subscriptions(self, customer_id):
        stripe["calls"].append(("subscriptions", customer_id))
        if stripe["error"]:
            raise stripe["error"]
        return copy.deepcopy(stripe["subscriptions"])

    def checkouts(self, customer_id):
        stripe["calls"].append(("checkouts", customer_id))
        if stripe["error"]:
            raise stripe["error"]
        return copy.deepcopy(stripe["checkouts"])

    def forbidden(self, *args, **kwargs):
        stripe["mutations"].append("forbidden")
        raise AssertionError("Stripe mutations are outside account removal")

    monkeypatch.setattr(StripeGateway, "list_subscriptions", subscriptions)
    monkeypatch.setattr(StripeGateway, "list_open_checkout_sessions", checkouts)
    for name in ("create_customer", "create_checkout_session", "create_portal_session", "retrieve_subscription", "construct_event"):
        monkeypatch.setattr(StripeGateway, name, forbidden)
    app.dependency_overrides[get_stripe_gateway] = lambda: StripeGateway(env.settings)
    original_async, original_sync = httpx.AsyncClient.__init__, httpx.Client.__init__
    env.http_options = []

    def wire(original):
        def initialize(self, *args, **kwargs):
            if not isinstance(kwargs.get("transport"), httpx.ASGITransport):
                env.http_options.append(dict(kwargs))
                kwargs["transport"] = httpx.MockTransport(graph.handle)
            original(self, *args, **kwargs)
        return initialize

    monkeypatch.setattr(httpx.AsyncClient, "__init__", wire(original_async))
    monkeypatch.setattr(httpx.Client, "__init__", wire(original_sync))
    yield env
    app.dependency_overrides.pop(get_settings, None)
    app.dependency_overrides.pop(get_stripe_gateway, None)


async def _inventory_absent(e):
    async with e.sessions() as session:
        t, b = e.target, e.other
        predicates = {
            User: User.id == t["user_id"], Organization: Organization.id == t["org_id"],
            Credential: Credential.user_id == t["user_id"], RefreshToken: RefreshToken.user_id == t["user_id"],
            ExternalIdentity: ExternalIdentity.user_id == t["user_id"],
            Membership: sa.or_(Membership.user_id == t["user_id"], Membership.org_id == t["org_id"]),
            Subscription: Subscription.org_id == t["org_id"], Application: Application.org_id == t["org_id"],
            AuditEvent: sa.or_(AuditEvent.user_id == t["user_id"], AuditEvent.org_id == t["org_id"]),
            VerificationToken: sa.or_(VerificationToken.user_id == t["user_id"], sa.and_(
                VerificationToken.user_id.is_(None), sa.func.lower(sa.func.trim(VerificationToken.email)) == t["email"])),
            Invitation: sa.or_(Invitation.org_id == t["org_id"], Invitation.inviter_user_id == t["user_id"],
                               sa.func.lower(sa.func.trim(Invitation.email)) == t["email"]),
        }
        for model, predicate in predicates.items():
            count = await session.scalar(sa.select(sa.func.count()).select_from(model).where(predicate))
            assert count == 0, f"hard-delete inventory: {model.__tablename__} must be absent"
        for model, pk in ((User, b["user_id"]), (Organization, b["org_id"]), (Credential, b["user_id"]),
                          (RefreshToken, _id("other-refresh")), (ExternalIdentity, _id("other-link")),
                          (Membership, _id("other-membership")), (AuditEvent, _id("other-audit")),
                          (VerificationToken, _id("other-verify")), (VerificationToken, _id("foreign-user-same-email")),
                          (Invitation, _id("other-invite")), (StripeEvent, "evt_312_keep")):
            assert await session.get(model, pk) is not None, f"unrelated/global {model.__tablename__} must survive"
        assert await session.scalar(sa.select(sa.func.count()).select_from(Plan)) == 6


def _receipt(data):
    assert set(data) == RECEIPT_KEYS, "receipt must omit every target selector and prepared_at"
    assert data["state"] == "complete" and data["next"] is None and data["completed_at"]
    for stage in STAGES:
        assert set(data["steps"][stage]) == {"state", "outcome", "started_at", "finished_at"}
        assert data["steps"][stage]["state"] == "done"
        assert _utc(data["steps"][stage]["finished_at"]) >= _utc(data["steps"][stage]["started_at"])


async def _run(e, monkeypatch, mutation, witness, assertion):
    # Baseline must pass in the same process before installing a mutant. Reset
    # inside witness gives each invocation an independently committed fixture.
    await asyncio.wait_for(witness(), timeout=60)
    if mutation is None:
        return
    with monkeypatch.context() as patch:
        with _mutation(e, patch, mutation) as applied:
            with pytest.raises(AssertionError, match=assertion):
                await asyncio.wait_for(witness(), timeout=60)
            assert applied["applied"] == 1, f"{mutation}: exactly one boundary must be patched"
            assert applied["hits"] > 0, f"{mutation}: mutation must execute"


@_variants()
async def test_product_list(removal_env, monkeypatch, mutation):
    _capability()
    e = removal_env
    for product in ("devgenie", "cloudgenie"):
        await e.reset(product)
        # Associated shared accounts remain visible, with their real count.
        shared = await e.account("shared", product)
        extra = await e.account("extra", None)
        async with e.sessions() as session:
            session.add(Membership(user_id=extra["user_id"], org_id=shared["org_id"], role=Role.MEMBER, products=[product]))
            await session.commit()
        before = await e.snapshot()
        data = _expect(await e.client.get("/api/v1/admin/accounts", params={"product": product}, headers=e.headers), 200)
        assert set(data) == {"product", "accounts"} and data["product"] == product
        rows = data["accounts"]
        assert rows == sorted(rows, key=lambda r: (r["signup_at"], r["user_id"], r["organisation"]["id"]))
        for row in rows:
            assert set(row) == {"user_id", "email", "organisation", "member_count", "plan", "signup_at"}
            assert set(row["organisation"]) == {"id", "name"}
            assert row["plan"] == "lite"
        assert e.operator["user_id"] not in {r["user_id"] for r in rows}, "unallocated users must not be advertised as product accounts"
        assert {r["user_id"] for r in rows} == {e.target["user_id"], e.other["user_id"], shared["user_id"], extra["user_id"]}
        assert [r["member_count"] for r in rows if r["organisation"]["id"] == shared["org_id"]] == [2, 2]
        assert await e.snapshot() == before and not e.graph.calls and not e.stripe["mutations"]
        _refusal(await e.client.get("/api/v1/admin/accounts", params={"product": "unknown"}, headers=e.headers), "product_not_found", 404)
        _expect(await e.client.get("/api/v1/admin/accounts", params={"product": product, "email": e.target["email"]}, headers=e.headers), 422)
        operation_id = await e.start()
        _refusal(await e.preview(), "operation_exists", operation_id=operation_id)


async def _change_scope(e, scenario):
    t, b = e.target, e.other
    async with e.sessions() as session:
        user = await session.get(User, t["user_id"])
        org = await session.get(Organization, t["org_id"])
        member = (await session.execute(sa.select(Membership).where(Membership.user_id == t["user_id"]))).scalar_one()
        if scenario == "shared_org":
            session.add(Membership(user_id=b["user_id"], org_id=t["org_id"], role=Role.MEMBER, products=[e.product]))
        elif scenario == "other_memberships":
            session.add(Membership(user_id=t["user_id"], org_id=b["org_id"], role=Role.MEMBER, products=[]))
        elif scenario == "other_product":
            member.products = [e.product, "cloudgenie" if e.product == "devgenie" else "devgenie"]
        elif scenario == "product_ambiguous":
            member.products = []
        elif scenario == "unverified_email":
            user.is_verified = False
        elif scenario == "identity_ambiguous":
            session.add(ExternalIdentity(user_id=t["user_id"], provider=ExternalProvider.GOOGLE, provider_user_id="google-312", email=t["email"]))
        elif scenario == "application":
            session.add(Application(org_id=t["org_id"], name="unattributed", client_id="app_312", secret_hash="hash"))
        elif scenario in ("paid_plan", "billing_ambiguous", "orphan_subscription", "subscription_product"):
            product = "cloudgenie" if scenario == "subscription_product" else e.product
            plan = (await session.execute(sa.select(Plan).where(Plan.product == product,
                    Plan.code == ("pro" if scenario == "paid_plan" else "lite")))).scalar_one()
            session.add(Subscription(org_id=t["org_id"], product=product, plan_id=plan.id, status="active",
                                     source="manual" if scenario == "paid_plan" else "stripe",
                                     stripe_customer_id="cus_conflicting" if scenario == "billing_ambiguous" else None,
                                     stripe_subscription_id="sub_orphan" if scenario == "orphan_subscription" else None))
            if scenario == "orphan_subscription":
                org.stripe_customer_id = None
        elif scenario == "email":
            user.email = user.normalized_email = "changed@removal.example"
        elif scenario == "org_name":
            org.name = "changed organisation"
        elif scenario == "org_active":
            org.is_active = False
        elif scenario == "user_active":
            user.is_active = False
        elif scenario == "customer":
            org.stripe_customer_id = "cus_replaced"
        elif scenario == "link":
            session.add(ExternalIdentity(user_id=t["user_id"], provider=ExternalProvider.ENTRA_EXTERNAL,
                                         provider_user_id=_id("new-link"), email=t["email"]))
        elif scenario == "role":
            member.role = Role.MEMBER
        else:
            raise AssertionError(f"unknown synthetic change {scenario}")
        await session.commit()


@_variants("U13", "U15")
async def test_refusals(removal_env, monkeypatch, mutation):
    _capability()
    e = removal_env

    async def witness():
        cases = [(r, r, 409) for r in ("shared_org", "other_memberships", "other_product", "product_ambiguous",
                    "paid_plan", "billing_ambiguous", "identity_ambiguous", "unverified_email")]
        cases += [("application", "other_product", 409), ("orphan_subscription", "billing_ambiguous", 409),
                  ("subscription_product", "other_product", 409), ("operator_target", "operator_target", 409),
                  ("not_found", "user_not_found", 404), ("unknown_product", "product_not_found", 404)]
        cases += [("stripe:" + s, "live_stripe_subscription", 409) for s in (
            "active", "trialing", "past_due", "unpaid", "incomplete", "paused", "unknown")]
        cases += [("malformed_stripe", "stripe_unavailable", 503), ("stripe_error", "stripe_unavailable", 503),
                  ("open_checkout", "open_checkout", 409), ("graph_unconfigured", "graph_unconfigured", 503)]
        for scenario, reason, status in cases:
            await e.reset()
            kwargs = {}
            if scenario.startswith("stripe:"):
                # No local paid row: the guard must read the WHOLE customer.
                e.stripe["subscriptions"] = [{"id": "sub_unmapped", "status": scenario.split(":")[1]}]
            elif scenario == "malformed_stripe":
                e.stripe["subscriptions"] = [{"id": "sub_bad"}]
            elif scenario == "stripe_error":
                e.stripe["error"] = RuntimeError("private Stripe error " + GRAPH_SECRET)
            elif scenario == "open_checkout":
                e.stripe["checkouts"] = [{"url": "https://checkout.stripe.test/private", "metadata": {}}]
            elif scenario == "operator_target":
                e.settings = e.settings.model_copy(update={"PLATFORM_OPERATOR_USER_IDS": [e.operator["user_id"], e.target["user_id"]]})
            elif scenario == "not_found":
                kwargs["email"] = "absent@removal.example"
            elif scenario == "unknown_product":
                kwargs["product"] = "unknown"
            elif scenario == "graph_unconfigured":
                e.settings = e.settings.model_copy(update={"REMOVAL_GRAPH_CLIENT_SECRET": None})
            else:
                await _change_scope(e, scenario)
            before = await e.snapshot()
            response = await e.preview(**kwargs)
            assert response.status_code == status and response.json() == {"ok": False, "reason": reason}, f"refusal behavior: {scenario}"
            _expect(response, status)
            assert await e.snapshot() == before, f"refusal behavior: {scenario} must be side-effect free"
            assert not e.graph.mutations and not e.stripe["mutations"]
        # Both terminal Stripe statuses are permitted, with no mutation.
        for terminal in ("canceled", "incomplete_expired"):
            await e.reset()
            e.stripe["subscriptions"] = [{"id": "sub_terminal", "status": terminal}]
            await e.start()
            assert {c[0] for c in e.stripe["calls"]} == {"subscriptions", "checkouts"}
        # normalize_email strips/case-folds; it does not remove +aliases.
        await e.reset()
        response = await e.preview(email="  TARGET@REMOVAL.EXAMPLE  ")
        _expect(response, 201)
        await e.reset()
        _refusal(await e.preview(email="target+alias@removal.example"), "user_not_found", 404)
        for body in ({"email": e.target["email"], "product": e.product, "org_id": e.other["org_id"]},
                     {"email": "x" * 321, "product": e.product}):
            _expect(await e.client.post(ROOT + "/preview", headers=e.headers, json=body), 422)

    await _run(e, monkeypatch, mutation, witness, "refusal behavior:")


@_variants("U6", "U14")
async def test_recheck_changes(removal_env, monkeypatch, mutation):
    _capability()
    e = removal_env

    async def witness():
        for change in ("shared_org", "other_memberships", "other_product", "product_ambiguous", "paid_plan",
                       "identity_ambiguous", "billing_ambiguous", "email", "org_name", "org_active", "user_active",
                       "customer", "link", "role", "graph_set", "graph_tenant", "stripe", "checkout"):
            await e.reset()
            operation_id = await e.start()
            if change == "graph_set":
                e.graph.objects[_id("late-object")] = e.graph.identity(_id("late-object"), e.target["email"])
            elif change == "graph_tenant":
                e.settings = e.settings.model_copy(update={"REMOVAL_GRAPH_TENANT_ID": _id("wrong-tenant")})
            elif change == "stripe":
                e.stripe["subscriptions"] = [{"status": "paused"}]
            elif change == "checkout":
                e.stripe["checkouts"] = [{"url": "https://checkout.stripe.test/open", "metadata": {}}]
            else:
                await _change_scope(e, change)
            before = await e.snapshot()
            response = await e.execute(operation_id)
            assert response.status_code in (409, 503), f"execute recheck: {change} must refuse before prepare"
            assert response.json()["reason"] in {"target_changed", "live_stripe_subscription", "open_checkout", "paid_plan",
                    "shared_org", "other_memberships", "other_product", "product_ambiguous", "identity_ambiguous", "billing_ambiguous"}
            assert await e.snapshot() == before, f"execute recheck: {change} must leave all rows unchanged"
            assert not e.graph.mutations and not e.stripe["mutations"]
        await e.reset()
        operation_id = await e.start()
        for path, method, params, body in (
            (f"{ROOT}/{operation_id}/execute", "POST", None, {"user_id": e.other["user_id"], "org_id": e.other["org_id"]}),
            (f"{ROOT}/{operation_id}/execute", "POST", {"email": e.other["email"]}, {}),
            (f"{ROOT}/{operation_id}", "GET", {"org_id": e.other["org_id"]}, None),
            (f"{ROOT}/{operation_id}/core-completion", "POST", None, {"product": e.product, "outcome": "erased_verified", "finished_at": _stamp(), "user_id": e.other["user_id"]}),
        ):
            before = await e.snapshot()
            response = await e.client.request(method, path, headers=e.headers, params=params, json=body)
            assert response.status_code == 422, "execute recheck: body/query cannot override frozen selectors"
            assert await e.snapshot() == before and not e.graph.mutations
        # Expiry is preview-only. Replacement validates first and is atomic.
        async with e.sessions() as session:
            op = await session.get(e.model, operation_id)
            op.preview_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
            await session.commit()
        before = await e.snapshot()
        _refusal(await e.status(operation_id), "preview_expired")
        _refusal(await e.execute(operation_id), "preview_expired")
        assert await e.snapshot() == before
        e.stripe["checkouts"] = [{"url": "https://checkout.stripe.test/open", "metadata": {}}]
        _refusal(await e.preview(), "open_checkout")
        assert await e.operation(operation_id) is not None
        e.stripe["checkouts"] = []
        replacement = await e.start()
        assert replacement != operation_id and await e.operation(operation_id) is None

    await _run(e, monkeypatch, mutation, witness, "execute recheck:")


@_variants("U19")
async def test_billing_read_order(removal_env, monkeypatch, mutation):
    _capability()
    e = removal_env
    original_checkouts = StripeGateway.list_open_checkout_sessions
    original_commit = AsyncSession.commit

    async def witness():
        for stage in ("preview", "prepare", "pre_delete"):
            await e.reset(inventory=True)
            operation_id = None if stage == "preview" else await e.start()
            before = await e.snapshot(operations=stage != "pre_delete")
            race = {"armed": False, "completed": 0}

            def arm():
                e.stripe["subscriptions"] = []
                e.stripe["checkouts"] = [{"url": "https://checkout.stripe.test/race", "metadata": {}}]
                e.stripe["calls"].clear()
                race["armed"] = True

            def checkouts(gateway, customer_id):
                if race["armed"]:
                    # The open checkout completes as its list is read, before
                    # the response is built. Subscriptions-first would observe
                    # [] and then [] and wrongly permit account removal.
                    e.stripe["checkouts"] = []
                    e.stripe["subscriptions"] = [{"id": "sub_312_race", "status": "active"}]
                    race["armed"] = False
                    race["completed"] += 1
                return original_checkouts(gateway, customer_id)

            async def arm_after_prepare(session):
                nonlocal before
                op = await session.get(e.model, operation_id)
                prepared = op is not None and op.prepare_state == "done" and op.uam_delete_state == "pending"
                await original_commit(session)
                if prepared and not race["armed"] and not race["completed"]:
                    persisted = await e.operation(operation_id)
                    assert persisted["prepare_state"] == "done", "pre-delete race must follow durable prepare"
                    # Preparation legitimately deactivates/revokes. Compare
                    # the refusal with that committed state in fresh sessions.
                    before = await e.snapshot(operations=False)
                    arm()

            with monkeypatch.context() as fault:
                fault.setattr(StripeGateway, "list_open_checkout_sessions", checkouts)
                if stage == "pre_delete":
                    fault.setattr(AsyncSession, "commit", arm_after_prepare)
                else:
                    arm()
                response = await e.preview() if stage == "preview" else await e.execute(operation_id)

            assert response.status_code == 409 and response.json().get("reason") in {
                "live_stripe_subscription", "open_checkout",
            }, f"billing read order: {stage} must refuse the completing checkout"
            _refusal(response, response.json()["reason"])
            assert race["completed"] == 1, f"billing read order: {stage} must exercise checkout completion"
            assert e.stripe["calls"] == [
                ("checkouts", "cus_312_target"), ("subscriptions", "cus_312_target"),
            ], f"billing read order: {stage} must read checkouts before subscriptions"
            assert await e.snapshot(operations=stage != "pre_delete") == before, f"billing read order: {stage} must leave account unchanged"
            assert not e.graph.mutations and not e.stripe["mutations"], f"billing read order: {stage} must not mutate providers"
            if stage == "pre_delete":
                op = await e.operation(operation_id)
                assert op["prepare_state"] == "done" and op["uam_delete_state"] != "done", "billing read order: pre-delete refusal must preserve prepare and stop deletion"

        # Clean Stripe reads still allow all three guards to succeed.
        await e.reset(inventory=True)
        await e.awaiting_core(await e.start())

    await _run(e, monkeypatch, mutation, witness, "billing read order:")


@_variants("U4", "U5")
async def test_operator_authority(removal_env, monkeypatch, mutation):
    _capability()
    e = removal_env

    async def witness():
        # Cartesian authority/route matrix; no dependency override bypasses auth.
        for authority in ("missing", "org_admin", "scope_only", "removed", "inactive", "deleted", "application", "licence", "service_secret", "allowed"):
            await e.reset()
            operation_id = await e.start()
            headers = e.headers
            if authority == "missing":
                headers = {}
            elif authority == "org_admin":
                headers = e.token(e.other, ["billing:write", "org:admin"])
            elif authority == "scope_only":
                headers = e.token(e.other)
            elif authority == "removed":
                e.settings = e.settings.model_copy(update={"PLATFORM_OPERATOR_USER_IDS": []})
            elif authority in ("inactive", "deleted"):
                async with e.sessions() as session:
                    if authority == "inactive":
                        await session.execute(sa.update(User).where(User.id == e.operator["user_id"]).values(is_active=False))
                    else:
                        await session.execute(sa.delete(User).where(User.id == e.operator["user_id"]))
                    await session.commit()
            elif authority == "application":
                headers = e.token(e.operator, client=True)
            elif authority == "licence":
                headers = {"Authorization": "Bearer licence-synthetic-312"}
            elif authority == "service_secret":
                headers = {"X-Service-Secret": e.settings.DEVGENIE_SERVICE_SECRET}
            before = await e.snapshot()
            seen = []

            def observe(conn, clause, multiparams, params, options):
                if isinstance(clause, sa.sql.Select):
                    seen.append({table.name for table in clause.get_final_froms() if hasattr(table, "name")})

            engine = e.sessions.kw["bind"].sync_engine
            sa.event.listen(engine, "before_execute", observe)
            try:
                proof_body = {"product": e.product, "outcome": "erased_verified", "finished_at": _stamp()}
                routes = (
                    ("GET", "/api/v1/admin/accounts", {"product": e.product}, None),
                    ("POST", ROOT + "/preview", None, {"email": e.target["email"], "product": e.product}),
                    ("POST", f"{ROOT}/{operation_id}/execute", None, {}),
                    ("GET", f"{ROOT}/{operation_id}", None, None),
                    ("POST", f"{ROOT}/{operation_id}/core-completion", None, proof_body),
                )
                for method, path, params, body in routes:
                    if path.endswith("/core-completion"):
                        # Core's finish must follow this matrix's execute/prepare.
                        proof_body = body = {**body, "finished_at": _stamp()}
                    e.graph.calls.clear()
                    e.stripe["calls"].clear()
                    seen.clear()
                    response = await e.client.request(method, path, headers={**headers, **e.proof(operation_id, proof_body)}, params=params, json=body)
                    if authority != "allowed":
                        assert response.status_code in (401, 403), f"operator authority: {authority} denied on {path}"
                        # Acceptance round 1 (Amendment 1): dependency refusals use the closed removal envelope.
                        assert response.json() == {"ok": False, "reason": "auth_invalid" if response.status_code == 401 else "forbidden"}
                        assert response.headers.get("cache-control") == "no-store"
                        assert not e.graph.calls and not e.stripe["calls"], "operator authority: deny before provider reads"
                        assert all(tables <= {"users", "credentials"} for tables in seen), "operator authority: deny before target/operation reads"
                    else:
                        expected = 409 if path.endswith("/preview") else 200
                        assert response.status_code == expected, f"operator authority: allowed operator must succeed on {path}"
                        if path.endswith("/core-completion"):
                            _receipt(response.json())
                if authority != "allowed":
                    assert await e.snapshot() == before, "operator authority: denial must have no row changes"
            finally:
                sa.event.remove(engine, "before_execute", observe)

    await _run(e, monkeypatch, mutation, witness, "operator authority:")


_DEPENDENT_MUTATIONS = tuple("U2:" + table for table in (
    "audit_events", "audit_org_only", "verification_tokens", "verification_null_email", "invitations", "invitation_email",
    "credentials", "refresh_tokens", "external_identities", "memberships", "subscriptions", "applications",
))


@_variants("U1", *_DEPENDENT_MUTATIONS)
async def test_hard_delete_inventory(removal_env, monkeypatch, mutation):
    _capability()
    e = removal_env

    async def witness():
        await e.reset(inventory=True)
        operation_id = await e.start()
        # Exercise the defensive applications DELETE too. Preview correctly
        # refuses applications; this in-transaction fault seeds one *after* the
        # scope recheck, immediately before SQL deletion starts. It makes no
        # claim about PostgreSQL phantom/locking behavior.
        engine = e.sessions.kw["bind"].sync_engine
        injected = []

        def late_application(conn, clause, multiparams, params, options):
            if isinstance(clause, sa.sql.dml.Delete) and not injected:
                injected.append(True)
                conn.execute(sa.insert(Application.__table__).values(id=_id("late-app"), org_id=e.target["org_id"],
                    name="fault-injected", client_id="late_312", secret_hash="hash", redirect_uris=[], allowed_scopes=[], is_active=True))

        sa.event.listen(engine, "before_execute", late_application)
        try:
            response = await e.execute(operation_id)
        finally:
            sa.event.remove(engine, "before_execute", late_application)
        assert injected, "hard-delete inventory: explicit bulk DELETE boundary must be exercised"
        await _inventory_absent(e)
        _expect(response, 200)
        op = await e.operation(operation_id)
        assert op["uam_delete_state"] == "done" and all(op[k] is not None for k in SELECTORS if k != "stripe_customer_id")
        assert op["core_erase_state"] == "pending" and op["state"] == "running"
        assert {url.rsplit("/", 1)[-1] for method, url in e.graph.mutations} == set(e.object_ids)
        assert not e.stripe["mutations"]

    await _run(e, monkeypatch, mutation, witness, "hard-delete inventory:")


@_variants("U3")
async def test_delete_transaction_rollback(removal_env, monkeypatch, mutation):
    _capability()
    e = removal_env

    async def witness():
        for boundary in ("midway", "commit"):
            await e.reset(inventory=True)
            operation_id = await e.start()
            original = AsyncSession.commit
            hits = []

            async def fail_delete_commit(session):
                op = await session.get(e.model, operation_id)
                if boundary == "commit" and op is not None and op.uam_delete_state == "done" and not hits:
                    hits.append("commit")
                    raise sa.exc.OperationalError("synthetic", {}, Exception("private storage body"))
                return await original(session)

            engine = e.sessions.kw["bind"].sync_engine

            def fail_midway(conn, clause, multiparams, params, options):
                if boundary == "midway" and isinstance(clause, sa.sql.dml.Delete):
                    hits.append(clause.table.name)
                    if len(hits) == 3:
                        raise sa.exc.OperationalError("synthetic", {}, Exception("private storage body"))

            before = await e.snapshot(operations=False)
            with monkeypatch.context() as fault:
                fault.setattr(AsyncSession, "commit", fail_delete_commit)
                sa.event.listen(engine, "before_execute", fail_midway)
                try:
                    response = await e.execute(operation_id)
                finally:
                    sa.event.remove(engine, "before_execute", fail_midway)
            assert hits, "rollback witness must actually inject its fault"
            op = await e.operation(operation_id)
            assert op["prepare_state"] == "done", "delete rollback: prepare must remain committed"
            assert op["uam_delete_state"] != "done", "delete rollback: effect and checkpoint must roll back together"
            assert op["uam_delete_finished_at"] is None, "delete rollback: failure cannot claim a finish"
            assert op["uam_delete_outcome"] == "storage_unavailable"
            assert response.status_code == 503 and not e.graph.mutations
            after = await e.snapshot(operations=False)
            # Only prepare's own inactive/update/revoked changes are allowed.
            for table in before.keys() - {"users", "refresh_tokens"}:
                assert after[table] == before[table], f"delete rollback: {table} deletions must roll back"
            async with e.sessions() as session:
                user = await session.get(User, e.target["user_id"])
                assert user is not None and not user.is_active
                token = await session.get(RefreshToken, _id("target-refresh"))
                assert token is not None and token.revoked_at is not None
            retry = await e.execute(operation_id)
            assert retry.status_code == 200, "delete rollback: retry must finish deletion with its checkpoint"
            await _inventory_absent(e)

    await _run(e, monkeypatch, mutation, witness, "delete rollback:")


@_variants("U8", "U9", "U10", "U16")
async def test_stage_failures_and_restart(removal_env, monkeypatch, mutation):
    _capability()
    e = removal_env

    async def witness():
        # A lost successful preview is discoverable by the next request.
        await e.reset(inventory=True)
        operation_id = await e.start()
        assert await e.operation(operation_id) is not None, "restart durability: preview must be durable"
        _refusal(await e.preview(), "operation_exists", operation_id=operation_id)
        for stage in ("preview", "prepare", "uam_delete", "core_erase"):
            for loss in ("before_commit", "after_commit"):
                await e.reset(inventory=True)
                operation_id = None if stage == "preview" else await e.start()
                if stage == "core_erase":
                    await e.awaiting_core(operation_id)
                original = AsyncSession.commit
                hits = []

                async def lose_ack(session):
                    # Find the journal without assuming a private service API.
                    ops = (await session.execute(sa.select(e.model))).scalars().all()
                    op = ops[0] if ops else next((o for o in session.new if isinstance(o, e.model)), None)
                    matches = op is not None and (
                        (stage == "preview" and op.state == "preview") or
                        (stage != "preview" and getattr(op, stage + "_state") == "done" and
                         (stage != "prepare" or op.uam_delete_state != "done"))
                    )
                    if matches and not hits:
                        hits.append(str(op.id))
                        if loss == "after_commit":
                            await original(session)
                        raise sa.exc.OperationalError("synthetic", {}, Exception("private commit acknowledgement"))
                    return await original(session)

                with monkeypatch.context() as fault:
                    fault.setattr(AsyncSession, "commit", lose_ack)
                    if stage == "preview":
                        response = await e.preview()
                    elif stage == "core_erase":
                        response = await e.complete(operation_id)
                    else:
                        response = await e.execute(operation_id)
                assert len(hits) == 1, "fault injection must hit exactly one commit"
                op_id = operation_id or hits[0]
                op = await e.operation(op_id)
                if stage == "preview":
                    if loss == "before_commit":
                        assert op is None, "restart durability: failed preview must leave no journal"
                    else:
                        assert op is not None, "restart durability: acknowledged-lost preview must survive"
                        _refusal(await e.preview(), "operation_exists", operation_id=op_id)
                    async with e.sessions() as session:
                        assert (await session.get(User, e.target["user_id"])).is_active
                        assert (await session.get(RefreshToken, _id("target-refresh"))).revoked_at is None
                    assert not e.graph.mutations
                    continue
                assert op is not None, "restart durability: journal must outlive every parent"
                if loss == "before_commit":
                    assert op[stage + "_state"] != "done", "restart durability: checkpoint cannot precede effect"
                    assert op[stage + "_finished_at"] is None
                    if stage == "core_erase":
                        assert op["state"] != "complete" and op["scope_snapshot"] is not None, "restart durability: incomplete core must retain selectors"
                else:
                    assert op[stage + "_state"] == "done", "restart durability: committed effect/checkpoint must survive lost acknowledgement"
                if stage == "prepare":
                    async with e.sessions() as session:
                        user = await session.get(User, e.target["user_id"])
                        refresh = await session.get(RefreshToken, _id("target-refresh"))
                        assert user is not None and user.is_active == (loss == "before_commit"), "restart durability: inactive state and prepare checkpoint are atomic"
                        assert (refresh.revoked_at is not None) == (loss == "after_commit"), "restart durability: token revocation and prepare checkpoint are atomic"
                    assert not e.graph.mutations, "restart durability: prepare failure must stop successors"
                if stage == "uam_delete":
                    async with e.sessions() as session:
                        present = await session.get(User, e.target["user_id"]) is not None
                        org_present = await session.get(Organization, e.target["org_id"]) is not None
                        assert present == org_present == (loss == "before_commit"), "restart durability: delete/checkpoint must be atomic"
                    assert not e.graph.mutations, "restart durability: UAM failure must stop successors"
                if stage == "core_erase" and loss == "after_commit":
                    _receipt(_expect(await e.status(op_id), 200))
                else:
                    assert response.status_code == 503, "restart durability: failure cannot be reported as complete"
                    # Running operations do not reapply preview expiry.
                    if op["prepare_state"] == "done":
                        async with e.sessions() as session:
                            await session.execute(sa.update(e.model).where(e.model.id == op_id).values(
                                preview_expires_at=datetime.now(timezone.utc) - timedelta(days=1)))
                            await session.commit()
                    if stage != "core_erase":
                        await e.awaiting_core(op_id)
                    _receipt(_expect(await e.complete(op_id), 200))
        # A missing parent before the UAM checkpoint is not ownership evidence.
        await e.reset()
        op_id = await e.start()
        async with e.sessions() as session:
            await session.execute(sa.delete(Organization).where(Organization.id == e.target["org_id"]))
            await session.commit()
        before = await e.snapshot()
        _refusal(await e.execute(op_id), "target_changed")
        assert await e.snapshot() == before and not e.graph.mutations

    await _run(e, monkeypatch, mutation, witness, "restart durability:")


@_variants("U12")
async def test_partial_entra_retry(removal_env, monkeypatch, mutation):
    _capability()
    e = removal_env

    async def witness():
        for fault in ("timeout", "unauthorized", "forbidden", "unavailable", "absence_read"):
            await e.reset(inventory=True)
            operation_id = await e.start()
            first, second = sorted(e.object_ids)
            path = f"/v1.0/users/{second}"
            if fault == "absence_read":
                def lose_absence(oid):
                    if oid == second:
                        e.graph.overrides[("GET", path)] = httpx.ReadTimeout("private absence read")
                e.graph.after_delete = lose_absence
            else:
                e.graph.overrides[("GET", path)] = {
                    "timeout": httpx.ReadTimeout("private graph timeout"),
                    "unauthorized": httpx.Response(401), "forbidden": httpx.Response(403),
                    "unavailable": httpx.Response(503),
                }[fault]
            response = await e.execute(operation_id)
            assert response.status_code == 503, "partial Entra retry: failure must stop completion"
            op = await e.operation(operation_id)
            assert op["prepare_state"] == op["uam_delete_state"] == "done"
            assert op["entra_delete_state"] != "done" and op["core_erase_state"] == "pending", "partial Entra retry: successors must remain unfinished"
            assert op["state"] != "complete" and op["scope_snapshot"] is not None
            objects = {o["object_id"]: o for o in op["entra_objects"]}
            assert objects[first]["state"] == "done" and objects[second]["state"] != "done", "partial Entra retry: persist only confirmed per-object absence"
            assert objects[second]["finished_at"] is None
            first_finish = objects[first]["finished_at"]
            await _inventory_absent(e)
            # A valid core proof still cannot skip the failed predecessor.
            _refusal(await e.complete(operation_id), "predecessor_incomplete")
            e.graph.overrides.clear()
            e.graph.after_delete = None
            e.graph.calls.clear()
            e.settings = e.settings.model_copy(update={"REMOVAL_GRAPH_CLIENT_SECRET": GRAPH_SECRET})
            await e.awaiting_core(operation_id)
            assert all(first not in url for _, url in e.graph.calls), "partial Entra retry: completed objects must never be repeated"
            assert all("?" not in url or "/v1.0/users?" not in url for _, url in e.graph.calls), "partial Entra retry: never rediscover by email after prepare"
            op = await e.operation(operation_id)
            assert {o["object_id"]: o for o in op["entra_objects"]}[first]["finished_at"] == first_finish
            _receipt(_expect(await e.complete(operation_id), 200))
        # Credential gap after a stopped valid run must remain a failure even
        # though both UAM parents are already gone.
        await e.reset()
        operation_id = await e.start()
        path = f"/v1.0/users/{sorted(e.object_ids)[0]}"
        e.graph.overrides[("GET", path)] = httpx.ReadTimeout("synthetic stop")
        assert (await e.execute(operation_id)).status_code == 503
        e.graph.overrides.clear()
        e.settings = e.settings.model_copy(update={"REMOVAL_GRAPH_CLIENT_SECRET": None})
        response = await e.execute(operation_id)
        assert response.status_code == 503 and response.json()["reason"] == "graph_unconfigured", "partial Entra retry: configuration gap is never an empty set"
        op = await e.operation(operation_id)
        assert op["entra_delete_state"] != "done" and op["core_erase_state"] == "pending"

    await _run(e, monkeypatch, mutation, witness, "partial Entra retry:")


@_variants()
async def test_concurrent_execute(removal_env, monkeypatch, mutation):
    _capability()
    e = await removal_env.reset(inventory=True)
    # Separate ASGI requests already use separate DB sessions. SQLite does not
    # establish production FOR UPDATE semantics; assert the observable local
    # idempotency and consistency, leaving actual PG locking to confirmation.
    responses = await asyncio.wait_for(asyncio.gather(e.preview(), e.preview()), timeout=10)
    assert sorted(r.status_code for r in responses) == [201, 409]
    created = next(r.json() for r in responses if r.status_code == 201)
    operation_id = created["operation_id"]
    exists = next(r for r in responses if r.status_code == 409)
    _refusal(exists, "operation_exists", operation_id=operation_id)
    responses = await asyncio.wait_for(asyncio.gather(e.execute(operation_id), e.execute(operation_id)), timeout=10)
    for response in responses:
        assert response.status_code == 200, response.text
        assert response.json()["next"] == "core_erase"
    await _inventory_absent(e)
    assert len(e.graph.mutations) == len(e.object_ids), "concurrent requests must observe durable per-object checkpoints"
    responses = await asyncio.wait_for(asyncio.gather(e.complete(operation_id), e.complete(operation_id)), timeout=10)
    # Acceptance round 1: exactly one completion wins; the other is the closed replay refusal.
    assert sorted(r.status_code for r in responses) == [200, 409], [r.text for r in responses]
    _receipt(_expect(next(r for r in responses if r.status_code == 200), 200))
    _refusal(next(r for r in responses if r.status_code == 409), "operation_complete")
    async with e.sessions() as session:
        assert await session.scalar(sa.select(sa.func.count()).select_from(e.model)) == 1


@_variants("U11")
async def test_same_email_replacement(removal_env, monkeypatch, mutation):
    _capability()
    e = removal_env

    async def witness():
        await e.reset(inventory=True)
        operation_id = await e.start()
        path = f"/v1.0/users/{sorted(e.object_ids)[1]}"
        e.graph.overrides[("GET", path)] = httpx.ReadTimeout("synthetic interrupted operation")
        assert (await e.execute(operation_id)).status_code == 503
        await _inventory_absent(e)
        replacement = await e.account("replacement", e.product, email=e.target["email"])
        replacement_oid = _id("replacement-entra")
        e.replacement = {**replacement, "object_id": replacement_oid}
        e.graph.objects[replacement_oid] = e.graph.identity(replacement_oid, replacement["email"])
        async with e.sessions() as session:
            session.add(ExternalIdentity(user_id=replacement["user_id"], provider=ExternalProvider.ENTRA_EXTERNAL,
                                         provider_user_id=replacement_oid, email=replacement["email"]))
            await session.commit()
        e.graph.overrides.clear()
        e.graph.calls.clear()
        await e.awaiting_core(operation_id)
        async with e.sessions() as session:
            assert await session.get(User, replacement["user_id"]) is not None, "same-email replacement: fresh UAM user must survive"
            assert await session.get(Organization, replacement["org_id"]) is not None, "same-email replacement: fresh org must survive"
        assert replacement_oid in e.graph.objects, "same-email replacement: fresh Entra object must survive"
        assert not any(replacement_oid in url or "/v1.0/users?" in url for _, url in e.graph.calls), "same-email replacement: resume must use frozen IDs only"
        _receipt(_expect(await e.complete(operation_id), 200))
        calls = list(e.graph.calls)
        _receipt(_expect(await e.execute(operation_id), 200))
        assert e.graph.calls == calls
        assert replacement_oid in e.graph.objects

    await _run(e, monkeypatch, mutation, witness, "same-email replacement:")


def _leaks(text, secrets):
    return [secret for secret in secrets if secret and secret in text]


@_variants("U17")
async def test_receipt_privacy(removal_env, monkeypatch, caplog, mutation):
    _capability()
    e = removal_env

    async def witness():
        await e.reset(inventory=True)
        # Keep the HTTP client library loggers at INFO for the positive leak
        # control; Graph's module is responsible for suppressing its own lines.
        caplog.set_level(logging.INFO)
        operation_id = await e.start()
        secrets = [e.target["email"], e.target["user_id"], e.target["org_id"], "cus_312_target", TENANT,
                   *e.object_ids, GRAPH_SECRET, GRAPH_TOKEN, PROOF_KEY, e.headers["Authorization"].split()[1],
                   "private-provider-body-312"]
        assert _leaks("positive leak detector: " + " ".join(secrets), secrets) == secrets
        logging.getLogger("removal.test-control").warning("positive leak control %s", secrets[0])
        assert secrets[0] in _leaks(caplog.text, secrets), "positive control must detect a logged personal selector"
        caplog.clear()
        path = f"/v1.0/users/{sorted(e.object_ids)[1]}"
        e.graph.overrides[("GET", path)] = httpx.ReadTimeout("private-provider-body-312 " + e.target["email"] + " " + GRAPH_SECRET)
        response = await e.execute(operation_id)
        assert response.status_code == 503
        assert not _leaks(response.text, secrets), "receipt privacy: provider exception must not escape"
        assert not _leaks(caplog.text, secrets), "receipt privacy: library/removal failure logs must not expose selectors or credentials"
        op = await e.operation(operation_id)
        assert op["state"] != "complete" and op["scope_snapshot"] is not None
        e.graph.overrides.clear()
        await e.awaiting_core(operation_id)
        response = await e.complete(operation_id)
        assert response.status_code == 200, "receipt privacy: completion and scrubbing must commit together"
        data = _expect(response, 200)
        _receipt(data)
        op = await e.operation(operation_id)
        assert all(op[column] is None for column in SELECTORS), "receipt privacy: every recovery selector must be scrubbed"
        assert not _leaks(json.dumps(op, default=str), secrets), "receipt privacy: durable receipt must contain no personal selectors"
        assert not _leaks(response.text + caplog.text, secrets), "receipt privacy: success logs/receipt must contain no personal selectors"
        calls, stripe_calls = list(e.graph.calls), list(e.stripe["calls"])
        before = await e.snapshot()
        for response in (await e.status(operation_id), await e.execute(operation_id)):
            assert _expect(response, 200) == data, "receipt privacy: complete replay must return the unchanged receipt"
        _refusal(await e.complete(operation_id), "operation_complete")
        assert await e.snapshot() == before
        assert e.graph.calls == calls and e.stripe["calls"] == stripe_calls

    await _run(e, monkeypatch, mutation, witness, "receipt privacy:")


@_variants("U7", "U18")
async def test_core_completion_proof(removal_env, monkeypatch, mutation):
    _capability()
    e = removal_env

    async def witness():
        await e.reset()
        operation_id = await e.start()
        before = await e.snapshot()
        _refusal(await e.complete(operation_id), "predecessor_incomplete")
        assert await e.snapshot() == before
        await e.awaiting_core(operation_id)
        body = {"product": e.product, "outcome": "erased_verified", "finished_at": _stamp()}
        proof_now = int(time.time())
        cases = [
            ({}, body),
            (e.proof(operation_id, body, key="wrong-synthetic-key"), body),
            (e.proof(_id("other-operation"), body), body),
            (e.proof(operation_id, body, proof_time=proof_now - 121), body),
            (e.proof(operation_id, body, proof_time=proof_now + 121), body),
            ({**e.proof(operation_id, body), "X-Removal-Proof": "not-a-hex-signature"}, body),
            ({**e.proof(operation_id, body), "X-Removal-Proof-Time": "not-an-integer"}, body),
        ]
        # Keep +/-121 outside the window despite time spent in the matrix.
        with monkeypatch.context() as proof_clock:
            proof_clock.setattr(time, "time", lambda: proof_now)
            for headers, payload in cases:
                before = await e.snapshot()
                response = await e.complete(operation_id, body=payload, proof=False, headers=headers)
                assert response.status_code == 403, "core completion proof: operator bearer alone or invalid proof cannot certify erasure"
                assert await e.snapshot() == before, "core completion proof: rejected proof cannot change row or scrub selectors"
        for field, value in (("product", "cloudgenie"), ("outcome", "not_verified"),
                             ("finished_at", _stamp(datetime.now(timezone.utc) + timedelta(days=1))),
                             ("finished_at", "2000-01-01T00:00:00Z"),
                             ("finished_at", "2026-12-07T01:00:00+01:00")):
            payload = {**body, field: value}
            before = await e.snapshot()
            response = await e.complete(operation_id, body=payload)
            assert response.status_code in (403, 409, 422), f"core completion proof: reject invalid {field}"
            assert await e.snapshot() == before
        # A valid product proof never replaces live operator authority.
        before = await e.snapshot()
        response = await e.complete(operation_id, body=body, headers=e.token(e.other))
        assert response.status_code == 403, "core completion proof: both authenticators are required"
        assert await e.snapshot() == before
        e.settings = e.settings.model_copy(update={"PLATFORM_OPERATOR_USER_IDS": []})
        assert (await e.complete(operation_id, body=body)).status_code == 403
        e.settings = e.settings.model_copy(update={"PLATFORM_OPERATOR_USER_IDS": [e.operator["user_id"]]})
        receipt = _expect(await e.complete(operation_id, body=body), 200)
        _receipt(receipt)
        # Complete replays authenticate the product proof too.
        response = await e.complete(operation_id, body=body, proof=False)
        assert response.status_code == 403, "core completion proof: replay still requires proof"
        _refusal(await e.complete(operation_id, body=body), "operation_complete")
        status = _expect(await e.status(operation_id), 200)
        assert status == receipt and "proof" not in json.dumps(status).lower()

    await _run(e, monkeypatch, mutation, witness, "core completion proof:")


@_variants("U20")
async def test_completion_replay_refused(removal_env, monkeypatch, mutation):
    e = removal_env

    async def witness():
        e = await removal_env.reset()
        operation_id = await e.start()
        await e.awaiting_core(operation_id)
        body = {"product": e.product, "outcome": "erased_verified", "finished_at": _stamp()}
        headers = {**e.headers, **e.proof(operation_id, body)}
        path = f"{ROOT}/{operation_id}/core-completion"
        # Freeze the serialized request and proof headers for an identical replay.
        request = {"headers": headers, "content": json.dumps(body)}
        request["headers"] = {**headers, "Content-Type": "application/json"}
        receipt = _expect(await e.client.post(path, **request), 200)
        _receipt(receipt)
        completed = await e.operation(operation_id)
        assert all(completed[column] is None for column in SELECTORS)
        before = await e.snapshot()

        response = await e.client.post(path, **request)
        assert response.status_code == 409, "completion replay must be refused after the operation is complete"
        assert _expect(response, 409) == {"ok": False, "reason": "operation_complete"}
        assert await e.operation(operation_id) == completed, "refused replay must leave the operation unchanged"
        assert await e.snapshot() == before, "refused replay must leave all database rows unchanged"
        assert _expect(await e.status(operation_id), 200) == receipt
        assert _expect(await e.execute(operation_id), 200) == receipt
        assert await e.snapshot() == before, "status and execute retries must preserve the scrubbed receipt"

    await _run(e, monkeypatch, mutation, witness, "completion replay must be refused")


@_variants("U21")
async def test_closed_error_envelopes(removal_env, monkeypatch, mutation):
    e = removal_env

    async def witness():
        e = await removal_env.reset()
        operation_id = await e.start()
        name = "SYNTHETIC-PRIVATE-NAME-BRIEF312-ENVELOPE"
        email = "synthetic-private-envelope-312@removal.example"
        extra = "SYNTHETIC-PRIVATE-COMPLETION-BRIEF312-ENVELOPE"
        secret = "SECRET-EXCEPTION-TEXT"
        body = {"product": e.product, "outcome": "erased_verified", "finished_at": _stamp()}
        responses = []

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://test",
        ) as client:
            response = await client.post(ROOT + "/preview", headers=e.headers,
                                         json={"email": email, "product": e.product, "name": name})
            responses.append(("malformed preview", response, 422, "invalid_request", (name, email)))
            response = await client.post(
                f"{ROOT}/{operation_id}/core-completion",
                headers={**e.headers, **e.proof(operation_id, body)},
                json={**body, "extra": extra},
            )
            responses.append(("malformed completion", response, 422, "invalid_request", (extra,)))

            routes = (
                ("GET", "/api/v1/admin/accounts", {"product": e.product}, None),
                ("POST", ROOT + "/preview", None, {"email": e.target["email"], "product": e.product}),
                ("POST", f"{ROOT}/{operation_id}/execute", None, {}),
                ("GET", f"{ROOT}/{operation_id}", None, None),
                ("POST", f"{ROOT}/{operation_id}/core-completion", None, body),
            )
            for authority, headers, status, reason in (
                ("missing bearer", {}, 401, "auth_invalid"),
                ("non-operator", e.token(e.other), 403, "forbidden"),
            ):
                for method, path, params, payload in routes:
                    actual_headers = dict(headers)
                    if path.endswith("/core-completion"):
                        actual_headers.update(e.proof(operation_id, body))
                    response = await client.request(method, path, headers=actual_headers, params=params, json=payload)
                    responses.append((f"{authority}: {method} {path}", response, status, reason, ()))

            service = importlib.import_module("app.services.removal_service").RemovalService

            async def unexpected(self, *args, **kwargs):
                raise RuntimeError(secret)

            for method_name, method, path, payload in (
                ("preview", "POST", ROOT + "/preview", {"email": e.target["email"], "product": e.product}),
                ("status", "GET", f"{ROOT}/{operation_id}", None),
            ):
                with monkeypatch.context() as patch:
                    patch.setattr(service, method_name, unexpected)
                    response = await client.request(method, path, headers=e.headers, json=payload)
                responses.append((f"unexpected {method_name} exception", response, 500, "internal_error", (secret,)))

        # Exercise every route and exception path before checking the envelopes.
        for label, response, status, reason, submitted_values in responses:
            assert response.status_code == status, f"{label}: expected HTTP {status}, got {response.status_code}"
            assert response.headers.get("cache-control") == "no-store", f"{label}: errors must not be cached"
            assert response.json() == {"ok": False, "reason": reason}, f"{label}: error envelope must be closed"
            assert "detail" not in response.json(), f"{label}: default FastAPI detail must not escape"
            for value in submitted_values:
                assert value not in response.text, f"{label}: submitted values and exception text must not escape"

    await _run(e, monkeypatch, mutation, witness, "malformed preview: error envelope must be closed")


@_variants()
async def test_migration_shape(removal_env, monkeypatch, mutation):
    model = _capability()
    path = Path(__file__).resolve().parents[1] / "alembic/versions/20261207_000009_account_removal.py"
    assert path.is_file(), "account-removal migration 000009 is required"
    spec = importlib.util.spec_from_file_location("removal_migration_312", path)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    assert migration.revision == "20261207_000009" and migration.down_revision == "20261113_000008"
    from alembic.config import Config
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from alembic.script import ScriptDirectory
    assert ScriptDirectory.from_config(Config("alembic.ini")).get_heads() == [migration.revision]
    table = model.__table__
    expected = {"id", "product", "state", "created_at", "updated_at", "preview_expires_at", "completed_at", *SELECTORS}
    for stage in STAGES:
        expected.update(stage + suffix for suffix in ("_state", "_outcome", "_started_at", "_finished_at"))
    assert set(table.c.keys()) == expected
    assert not table.foreign_keys, "receipt cannot cascade away with the removed user/org"
    for field in SELECTORS + ("completed_at",):
        assert table.c[field].nullable
    for field in ("id", "product", "state", "created_at", "updated_at", "preview_expires_at"):
        assert not table.c[field].nullable
    partial = [i for i in table.indexes if i.unique and [c.name for c in i.columns] == ["user_id"]]
    assert len(partial) == 1
    for dialect in ("sqlite", "postgresql"):
        predicate = str(partial[0].dialect_options[dialect]["where"]).lower()
        assert "preview" in predicate and "running" in predicate
    checks = " ".join(str(c.sqltext).lower() for c in table.constraints if isinstance(c, sa.CheckConstraint))
    for value in ("preview", "running", "complete", "pending", "failed", "done", "completed_at", *SELECTORS):
        assert value in checks, f"DB constraints must cover {value}"
    output = io.StringIO()
    context = MigrationContext.configure(dialect_name="postgresql", opts={"as_sql": True, "output_buffer": output})
    with Operations.context(context):
        migration.upgrade()
    ddl = output.getvalue().lower()
    assert f"create table {table.name}" in ddl
    assert "foreign key" not in ddl
    assert "uuid" in ddl and "timestamp with time zone" in ddl and "jsonb" in ddl
    for column in expected:
        assert column in ddl
    assert "where" in ddl and "preview" in ddl and "running" in ddl
    # Compare CHECK and index DDL on both definitions, not only token presence.
    from sqlalchemy.dialects import postgresql
    model_ddl = str(sa.schema.CreateTable(table).compile(dialect=postgresql.dialect())).lower()
    normalize = lambda s: "".join(s.lower().split()).replace('"', "")
    for constraint in table.constraints:
        if isinstance(constraint, sa.CheckConstraint):
            assert normalize(str(constraint.sqltext)) in normalize(ddl)
    assert normalize(str(sa.schema.CreateIndex(partial[0]).compile(dialect=postgresql.dialect()))) in normalize(ddl)
    assert "jsonb" in model_ddl
    # Execute invalid writes only against the fixture SQLite DB, never a live
    # migration: prove constraints, duplicate unfinished targets and scrubbing.
    e = await removal_env.reset()
    op_id = await e.start()
    original = await e.operation(op_id)
    invalid = []
    invalid.extend({"state": state} for state in ("unknown", "complete"))
    for stage in STAGES:
        invalid += [{stage + "_state": "unknown"}, {stage + "_outcome": "raw provider text"}]
    invalid += [{field: None} for field in SELECTORS if field != "stripe_customer_id"]
    for values in invalid:
        async with e.sessions() as session:
            with pytest.raises(sa.exc.IntegrityError):
                await session.execute(sa.update(model).where(model.id == op_id).values(**values))
                await session.commit()
            await session.rollback()
    for retained in SELECTORS:
        values = {field: None for field in SELECTORS}
        values.update(state="complete", completed_at=datetime.now(timezone.utc))
        values.update({stage + "_state": "done" for stage in STAGES})
        values[retained] = original[retained] or "cus_scrub_check"
        async with e.sessions() as session:
            with pytest.raises(sa.exc.IntegrityError):
                await session.execute(sa.update(model).where(model.id == op_id).values(**values))
                await session.commit()
            await session.rollback()
    duplicate = {**original, "id": uuid.uuid4()}
    async with e.sessions() as session:
        with pytest.raises(sa.exc.IntegrityError):
            await session.execute(sa.insert(model).values(**duplicate))
            await session.commit()
        await session.rollback()


def _functions(module_names):
    """Include already-bound FastAPI dependency closures, without replacing auth."""
    found = {}
    for name in module_names:
        module = importlib.import_module(name)
        for value in vars(module).values():
            if inspect.isfunction(value) and value.__module__ == name:
                found[id(value)] = value
            elif inspect.isclass(value) and value.__module__ == name:
                for member in vars(value).values():
                    member = member.__func__ if isinstance(member, (staticmethod, classmethod)) else member
                    if inspect.isfunction(member):
                        found[id(member)] = member

    def visit(dependant):
        fn = getattr(dependant, "call", None)
        if inspect.isfunction(fn) and fn.__module__ in module_names:
            found[id(fn)] = fn
        for child in getattr(dependant, "dependencies", ()):
            visit(child)

    for route in app.routes:
        if hasattr(route, "dependant"):
            visit(route.dependant)
    return list(found.values())


def _has(node, text):
    # AST of executable code only: never comments or source-string substitution.
    return text in ast.unparse(node)


def _code_mutant(patch, modules, predicate, replace, stats, *, innermost=False):
    candidates = []
    for fn in _functions(modules):
        try:
            tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
        except (OSError, TypeError, IndentationError):
            continue
        root = tree.body[0]
        if not isinstance(root, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        matches = [node for node in ast.walk(root) if predicate(fn, node)]
        if innermost:
            matches = [n for n in matches if not any(m is not n and m in list(ast.walk(n)) for m in matches)]
        candidates.extend((fn, tree, node) for node in matches)
    # Dependency factories bind the same code to several FastAPI routes.
    # They are one lexical boundary; mutate every existing bound instance.
    groups = {}
    for candidate in candidates:
        fn, _, node = candidate
        groups.setdefault((fn.__code__, node.lineno, node.col_offset, type(node)), []).append(candidate)
    assert len(groups) == 1, f"mutation setup: expected one executable boundary, found {len(groups)}"
    equivalents = next(iter(groups.values()))
    fn, tree, target = equivalents[0]

    class Change(ast.NodeTransformer):
        def visit(self, node):
            if node is target:
                stats["applied"] += 1
                return replace(node)
            return super().visit(node)

    tree = Change().visit(tree)
    root = tree.body[0]
    root.decorator_list = []
    root.returns = None
    root.args.defaults = []
    root.args.kw_defaults = [None for _ in root.args.kwonlyargs]
    for arg in (*root.args.posonlyargs, *root.args.args, *root.args.kwonlyargs):
        arg.annotation = None
    ast.fix_missing_locations(tree)
    namespace = dict(fn.__globals__)
    namespace.update(inspect.getclosurevars(fn).nonlocals)
    exec(compile(tree, fn.__code__.co_filename, "exec"), namespace)
    replacement = namespace[fn.__name__]
    assert replacement.__code__.co_freevars == fn.__code__.co_freevars, "mutation setup: closure shape must be preserved"
    # Keep globals/defaults and every FastAPI reference to the real function.
    # The injected counter lives in the function's original globals temporarily.
    counter = f"_removal_mutation_counter_{id(stats)}"
    patch.setitem(fn.__globals__, counter, stats)
    body = ast.parse(f'{counter}["hits"] += 1').body[0]
    root.body.insert(1 if root.body and isinstance(root.body[0], ast.Expr) and isinstance(root.body[0].value, ast.Constant) else 0, body)
    ast.fix_missing_locations(tree)
    exec(compile(tree, fn.__code__.co_filename, "exec"), namespace)
    for bound, _, _ in equivalents:
        patch.setattr(bound, "__code__", namespace[fn.__name__].__code__)


def _guard(patch, modules, reason, stats, *, test_contains=None):
    def predicate(fn, node):
        return (isinstance(node, ast.If) and any(isinstance(v, ast.Constant) and v.value == reason
                for statement in node.body for v in ast.walk(statement)) and
                (test_contains is None or _has(node.test, test_contains)))

    def replace(node):
        node.test = ast.Constant(False)
        return node

    _code_mutant(patch, modules, predicate, replace, stats, innermost=True)


@contextmanager
def _mutation(e, patch, name):
    """One reversible semantic mutation at an existing code/SQL boundary.

    No production file or fixture is rewritten. The source transforms below
    require exactly one executable AST node, so implementation drift is a setup
    error, never a mutation kill. SQL mutants preserve every other statement.
    """
    stats = {"applied": 0, "hits": 0}
    removal = ("app.services.removal_service",)
    graph = ("app.services.graph_gateway",)
    listeners = []
    if name == "U1" or name.startswith("U2:"):
        table = name.split(":", 1)[1] if ":" in name else None
        table = {"audit_org_only": "audit_events", "verification_null_email": "verification_tokens",
                 "invitation_email": "invitations"}.get(table, table)

        def omit(conn, clause, multiparams, params, options):
            if isinstance(clause, sa.sql.dml.Delete) and clause.whereclause is not None and (
                    name == "U1" or clause.table.name == table):
                stats["hits"] += 1
                if name.endswith("audit_org_only"):
                    clause = clause.where(clause.table.c.user_id.is_not(None))
                elif name.endswith("verification_null_email"):
                    clause = clause.where(clause.table.c.user_id.is_not(None))
                elif name.endswith("invitation_email"):
                    clause = clause.where(clause.table.c.email != "  TARGET@REMOVAL.EXAMPLE  ")
                else:
                    clause = clause.where(sa.false())
            return clause, multiparams, params

        engine = e.sessions.kw["bind"].sync_engine
        sa.event.listen(engine, "before_execute", omit, retval=True)
        listeners.append((engine, "before_execute", omit))
        stats["applied"] = 1
    elif name == "U3":
        original = AsyncSession.commit

        async def split_checkpoint(session):
            ops = (await session.execute(sa.select(e.model))).scalars().all()
            op = next((o for o in ops if o.state == "running" and o.uam_delete_state == "done" and o.entra_delete_state != "done"), None)
            if op is not None and not stats["hits"]:
                stats["hits"] += 1
                op.uam_delete_state, op.uam_delete_outcome, op.uam_delete_finished_at = "pending", None, None
                await original(session)  # wrong: parents gone before checkpoint
                raise sa.exc.OperationalError("synthetic", {}, Exception("split checkpoint failure"))
            return await original(session)

        patch.setattr(AsyncSession, "commit", split_checkpoint)
        stats["applied"] = 1
    elif name in ("U4", "U5"):
        needle = "PLATFORM_OPERATOR_USER_IDS" if name == "U4" else "is_active"
        modules = ("app.security.dependencies",)

        def predicate(fn, node):
            return isinstance(node, ast.If) and _has(node.test, needle) and fn.__name__ == (
                "_dependency" if name == "U4" else "get_current_user")

        def disable(node):
            node.test = ast.Constant(False)
            return node

        _code_mutant(patch, modules, predicate, disable, stats)
    elif name == "U6":
        # Admit body selectors at the real execute body-validation boundary.
        # No client or active_operator override is installed.
        from pydantic_core import SchemaValidator
        routes = [r for r in app.routes if getattr(r, "path", "") == ROOT + "/{operation_id}/execute"]
        assert len(routes) == 1 and routes[0].body_field is not None, "mutation setup: execute request model required"
        adapter = routes[0].body_field._type_adapter
        schema = copy.deepcopy(adapter.core_schema)
        models = []

        def find(value):
            if isinstance(value, dict):
                if value.get("type") == "model" and value.get("config", {}).get("extra_fields_behavior") == "forbid":
                    models.append(value)
                for child in value.values():
                    find(child)
            elif isinstance(value, list):
                for child in value:
                    find(child)

        find(schema)
        assert len(models) == 1, "mutation setup: one forbidden-extra execute model required"
        models[0]["config"]["extra_fields_behavior"] = "allow"
        validator = SchemaValidator(schema)

        class CountedValidator:
            def validate_python(self, *args, **kwargs):
                stats["hits"] += 1
                return validator.validate_python(*args, **kwargs)

        patch.setattr(adapter, "validator", CountedValidator())
        stats["applied"] = 1
    elif name == "U7":
        _code_mutant(patch, removal, lambda fn, n: isinstance(n, ast.Call) and
            ((isinstance(n.func, ast.Attribute) and n.func.attr == "compare_digest") or
             (isinstance(n.func, ast.Name) and n.func.id == "compare_digest")), lambda n: ast.Constant(True), stats)
    elif name == "U8":
        def flush(n):
            n.func.attr = "flush"
            return n
        _code_mutant(patch, removal, lambda fn, n: "preview" in fn.__name__ and isinstance(n, ast.Call)
                     and isinstance(n.func, ast.Attribute) and n.func.attr == "commit", flush, stats)
    elif name == "U9":
        original = AsyncSession.execute
        commit_checkpoint = AsyncSession.commit

        async def premature(session, statement, *args, **kwargs):
            if isinstance(statement, sa.sql.dml.Delete) and statement.whereclause is not None:
                ops = (await original(session, sa.select(e.model))).scalars().all()
                op = next((o for o in ops if o.prepare_state == "done" and o.uam_delete_state != "done"), None)
                if op is not None:
                    stats["hits"] += 1
                    op.uam_delete_state = "done"
                    op.uam_delete_outcome = "deleted_verified"
                    op.uam_delete_started_at = op.uam_delete_finished_at = datetime.now(timezone.utc)
                    # Commit the mutant checkpoint before the witness's
                    # later stage-commit fault can intercept it.
                    await commit_checkpoint(session)  # wrong: confirms before DELETE
            return await original(session, statement, *args, **kwargs)

        patch.setattr(AsyncSession, "execute", premature)
        stats["applied"] = 1
    elif name == "U10":
        def predicate(fn, n):
            return ("execute" in fn.__name__ and isinstance(n, ast.ExceptHandler) and
                    any(isinstance(x, (ast.Raise, ast.Return)) for x in n.body))

        def continue_failure(n):
            indices = [i for i, statement in enumerate(n.body) if isinstance(statement, (ast.Raise, ast.Return))]
            assert len(indices) == 1, "mutation setup: one failure stop required"
            n.body[indices[0]] = ast.Pass()
            return n

        _code_mutant(patch, removal, predicate, continue_failure, stats)
    elif name in ("U11", "U12"):
        from sqlalchemy.orm import Session

        def retarget(session, obj):
            if not isinstance(obj, e.model) or obj.state != "running" or obj.uam_delete_state != "done":
                return
            if name == "U11" and e.replacement is not None:
                stats["hits"] += 1
                obj.user_id, obj.org_id = e.replacement["user_id"], e.replacement["org_id"]
                obj.entra_objects = [{"object_id": e.replacement["object_id"], "state": "pending",
                                      "outcome": None, "started_at": None, "finished_at": None}]
            elif name == "U12" and obj.entra_delete_state != "done" and any(o["state"] == "done" for o in obj.entra_objects):
                stats["hits"] += 1
                obj.entra_objects = [{**o, "state": "pending", "outcome": None, "finished_at": None} for o in obj.entra_objects]

        sa.event.listen(Session, "loaded_as_persistent", retarget)
        listeners.append((Session, "loaded_as_persistent", retarget))
        stats["applied"] = 1
    elif name in ("U13", "U14", "U15"):
        _guard(patch, removal, {"U13": "live_stripe_subscription", "U14": "target_changed", "U15": "open_checkout"}[name],
               stats, test_contains="scope" if name == "U14" else None)
    elif name == "U16":
        original = AsyncSession.commit

        async def finally_success(session):
            ops = (await session.execute(sa.select(e.model))).scalars().all()
            for op in ops:
                if any(getattr(op, stage + "_state") == "failed" for stage in STAGES):
                    stats["hits"] += 1
                    now = datetime.now(timezone.utc)
                    for stage, outcome in zip(STAGES, ("deactivated_tokens_revoked", "deleted_verified", "confirmed_absent", "erased_verified")):
                        setattr(op, stage + "_state", "done")
                        setattr(op, stage + "_outcome", outcome)
                        setattr(op, stage + "_started_at", getattr(op, stage + "_started_at") or now)
                        setattr(op, stage + "_finished_at", now)
                    op.state, op.completed_at = "complete", now
                    for column in SELECTORS:
                        setattr(op, column, None)
            return await original(session)

        patch.setattr(AsyncSession, "commit", finally_success)
        stats["applied"] = 1
    elif name == "U17":
        def predicate(fn, n):
            return ((isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and n.value.value is None and
                     any(isinstance(t, ast.Attribute) and t.attr == "scope_snapshot" for t in n.targets)) or
                    (isinstance(n, ast.keyword) and n.arg == "scope_snapshot" and isinstance(n.value, ast.Constant) and n.value.value is None))

        _code_mutant(patch, removal, predicate, lambda n: None if isinstance(n, ast.keyword) else ast.Pass(), stats)
    elif name == "U18":
        def predicate(fn, n):
            return (isinstance(n, ast.If) and _has(n.test, "proof") and _has(n.test, "not ") and
                    any(isinstance(x, ast.Constant) and x.value == 403 for s in n.body for x in ast.walk(s)))

        def no_proof(n):
            n.test = ast.Constant(False)
            return n

        _code_mutant(patch, removal, predicate, no_proof, stats, innermost=True)
    elif name == "U19":
        def reads(statement, method):
            return isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Expr)) and any(
                isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == method
                for n in ast.walk(statement))

        def read_pair(node):
            for field, statements in ast.iter_fields(node):
                if isinstance(statements, list):
                    for index, (first, second) in enumerate(zip(statements, statements[1:])):
                        if (reads(first, "list_open_checkout_sessions") and
                                reads(second, "list_subscriptions")):
                            yield field, index

        def reverse_reads(node):
            pairs = list(read_pair(node))
            assert len(pairs) == 1, "mutation setup: one adjacent billing read pair required"
            field, index = pairs[0]
            statements = getattr(node, field)
            statements[index], statements[index + 1] = statements[index + 1], statements[index]
            return node

        _code_mutant(patch, removal, lambda fn, n: bool(list(read_pair(n))), reverse_reads, stats)
    elif name == "U20":
        def predicate(fn, node):
            return (fn.__name__ == "complete" and isinstance(node, ast.If) and
                    any(isinstance(n, ast.Constant) and n.value == "operation_complete"
                        for statement in node.body for n in ast.walk(statement)))

        _code_mutant(patch, removal, predicate,
                     lambda node: ast.parse("if op.state == 'complete':\n    return self.view(op)").body[0], stats)
    elif name == "U21":
        from fastapi.exception_handlers import request_validation_exception_handler
        from app.api.v1.admin import RemovalRoute

        async def default_validation(self, request, exc):
            stats["hits"] += 1
            return await request_validation_exception_handler(request, exc)

        patch.setattr(RemovalRoute, "validation_error", default_validation)
        stats["applied"] = 1
    elif name == "G1":
        _code_mutant(patch, graph, lambda fn, n: isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and
                     n.func.attr == "get" and n.args and isinstance(n.args[0], ast.Constant) and n.args[0].value == "@odata.nextLink",
                     lambda n: ast.Constant(None), stats)
    elif name == "G2":
        def substring(n):
            left, right = n.left, n.comparators[0]
            identity = left if _has(left, "issuerAssignedId") else right
            email = right if identity is left else left
            return ast.Compare(left=email, ops=[ast.In()], comparators=[identity])

        _code_mutant(patch, graph, lambda fn, n: isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], ast.Eq)
                     and _has(n, "issuerAssignedId"), substring, stats)
    elif name == "G3":
        _code_mutant(patch, graph, lambda fn, n: isinstance(n, ast.FormattedValue) and _has(n.value, "tenant") and
                     "token" in fn.__name__, lambda n: ast.FormattedValue(value=ast.Constant(_id("wrong-tenant")), conversion=-1), stats)
    elif name == "G4":
        def predicate(fn, n):
            value = n.value if isinstance(n, (ast.Expr, ast.Assign)) else None
            return isinstance(value, ast.Await) and isinstance(value.value, ast.Call) and isinstance(value.value.func, ast.Attribute) and value.value.func.attr == "delete"

        _code_mutant(patch, graph, predicate, lambda n: [n, ast.Return(value=ast.Constant("deleted_confirmed"))], stats)
    elif name == "G5":
        def predicate(fn, n):
            return isinstance(n, ast.If) and (_has(n.test, "hostname") or _has(n.test, "netloc")) and any(
                isinstance(x, ast.Raise) for s in n.body for x in ast.walk(s))

        def no_origin_guard(n):
            n.test = ast.Constant(False)
            return n

        _code_mutant(patch, graph, predicate, no_origin_guard, stats, innermost=True)
    else:
        raise AssertionError(f"unknown mutation {name}")
    try:
        yield stats
    finally:
        for target, event, listener in reversed(listeners):
            sa.event.remove(target, event, listener)

