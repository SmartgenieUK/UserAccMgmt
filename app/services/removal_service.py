"""Generic operator removal, with effects and recovery checkpoints in the DB."""
from __future__ import annotations

import copy
import hashlib
import hmac
import re
import time
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import select, delete, or_, and_, func, text
from sqlalchemy.exc import SQLAlchemyError, IntegrityError

from app.models import (
    AccountRemovalOperation, User, Organization, Membership, Subscription,
    ExternalIdentity, ExternalProvider, Application, AuditEvent, VerificationToken,
    Invitation, Credential, RefreshToken, Plan,
)
from app.services.audit_service import AuditService
from app.services.entitlement_service import EntitlementService
from app.services.token_service import TokenService
from app.services.graph_gateway import GraphGateway, GraphError
from app.utils.security import normalize_email
from app.utils.time import utcnow

STAGES = ("prepare", "uam_delete", "entra_delete", "core_erase")
SUCCESS = {"prepare": "deactivated_tokens_revoked", "uam_delete": "deleted_verified",
           "entra_delete": "confirmed_absent", "core_erase": "erased_verified"}


class RemovalRefusal(Exception):
    def __init__(self, reason, status=409, operation_id=None):
        self.reason, self.status, self.operation_id = reason, status, operation_id
        super().__init__(reason)


class RemovalStorageError(Exception):
    pass


def stamp(value):
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if value else None


def scalar_value(value):
    if isinstance(value, datetime):
        return stamp(value)
    if isinstance(value, uuid.UUID):
        return str(value)
    if hasattr(value, "value"):
        return value.value
    return value


def snapshot_rows(rows, fields):
    return [{field: sorted(getattr(row, field)) if field == "products" else
             scalar_value(getattr(row, field)) for field in fields}
            for row in sorted(rows, key=lambda r: str(r.id))]


class RemovalService:
    def __init__(self, session, settings, stripe):
        self.session, self.settings, self.stripe = session, settings, stripe
        self.graph = GraphGateway(settings)
        self.entitlements = EntitlementService(session, settings, AuditService(session, settings))

    async def _transaction(self):
        # Authority was established using this session, with no mutations. End
        # its read transaction before starting the removal lock order.
        if self.session.in_transaction():
            await self.session.rollback()
        if self.session.bind.dialect.name == "sqlite":
            # SQLite has no FOR UPDATE; reserve its writer before any reads.
            # All recovery state still lives in the database, across processes.
            await self.session.execute(text("BEGIN IMMEDIATE"))

    async def _rows(self, model, predicate):
        return list((await self.session.execute(select(model).where(predicate).with_for_update()
                    .execution_options(populate_existing=True))).scalars().all())

    async def _operation(self, operation_id):
        rows = await self._rows(AccountRemovalOperation, AccountRemovalOperation.id == operation_id)
        if not rows:
            raise RemovalRefusal("operation_not_found", 404)
        return rows[0]

    async def _product(self, product):
        if await self.session.scalar(select(Plan.id).where(Plan.product == product).limit(1)) is None:
            raise RemovalRefusal("product_not_found", 404)

    async def accounts(self, product):
        await self._product(product)
        accounts = []
        memberships = (await self.session.execute(select(Membership))).scalars().all()
        subscriptions = (await self.session.execute(select(Subscription))).scalars().all()
        for member in memberships:
            if product not in (member.products or []) and not any(
                    s.org_id == member.org_id and s.product == product for s in subscriptions):
                continue
            user = await self.session.get(User, member.user_id)
            org = await self.session.get(Organization, member.org_id)
            if user is None or org is None:
                continue
            entitlement = await self.entitlements.resolve(str(org.id), product)
            accounts.append({"user_id": str(user.id), "email": user.email,
                             "organisation": {"id": str(org.id), "name": org.name},
                             "member_count": sum(m.org_id == org.id for m in memberships),
                             "plan": entitlement.tier, "signup_at": stamp(user.created_at)})
        accounts.sort(key=lambda r: (r["signup_at"], r["user_id"], r["organisation"]["id"]))
        return {"product": product, "accounts": accounts}

    async def _scope(self, user_id, org_id):
        orgs = await self._rows(Organization, Organization.id == org_id)
        users = await self._rows(User, User.id == user_id)
        if len(orgs) != 1 or len(users) != 1:
            raise RemovalRefusal("target_changed")
        user, org = users[0], orgs[0]
        members = await self._rows(Membership, or_(Membership.user_id == user_id, Membership.org_id == org_id))
        subs = await self._rows(Subscription, Subscription.org_id == org_id)
        links = await self._rows(ExternalIdentity, ExternalIdentity.user_id == user_id)
        apps = await self._rows(Application, Application.org_id == org_id)
        scope = {
            "user_updated_at": stamp(user.updated_at), "user_is_active": user.is_active,
            "user_is_verified": user.is_verified, "org_name": org.name, "org_is_active": org.is_active,
            "memberships": snapshot_rows(members, ("id", "user_id", "org_id", "role", "products", "updated_at")),
            "subscriptions": snapshot_rows(subs, ("id", "product", "plan_id", "status", "source", "seats",
                "current_period_end", "cancel_at_period_end", "stripe_customer_id", "stripe_subscription_id", "updated_at")),
            "external_links": snapshot_rows(links, ("id", "provider", "provider_user_id", "email")),
            "application_ids": sorted(str(a.id) for a in apps),
        }
        return user, org, members, subs, links, apps, scope

    async def _validate(self, user, org, members, subs, links, apps, product):
        if str(user.id) in self.settings.PLATFORM_OPERATOR_USER_IDS:
            raise RemovalRefusal("operator_target")
        if not user.is_verified:
            raise RemovalRefusal("unverified_email")
        if sum(m.user_id == user.id for m in members) != 1:
            raise RemovalRefusal("other_memberships")
        if sum(m.org_id == org.id for m in members) != 1:
            raise RemovalRefusal("shared_org")
        products = {p for m in members for p in (m.products or [])} | {s.product for s in subs}
        if not products:
            raise RemovalRefusal("product_ambiguous")
        if products != {product} or apps:
            raise RemovalRefusal("other_product")
        if any(link.provider != ExternalProvider.ENTRA_EXTERNAL for link in links):
            raise RemovalRefusal("identity_ambiguous")
        entitlement = await self.entitlements.resolve(str(org.id), product)
        if entitlement.tier != "lite":
            raise RemovalRefusal("paid_plan")
        customers = {s.stripe_customer_id for s in subs if s.stripe_customer_id}
        if org.stripe_customer_id:
            customers.add(org.stripe_customer_id)
        if len(customers) > 1 or (not customers and any(s.stripe_subscription_id for s in subs)):
            raise RemovalRefusal("billing_ambiguous")
        return next(iter(customers), None)

    async def _billing(self, customer):
        if customer is None:
            return
        try:
            checkouts = self.stripe.list_open_checkout_sessions(customer)
            subscriptions = self.stripe.list_subscriptions(customer)
        except Exception:
            raise RemovalRefusal("stripe_unavailable", 503) from None
        if (not isinstance(checkouts, list) or any(not isinstance(c, dict) for c in checkouts) or
                not isinstance(subscriptions, list) or any(not isinstance(s, dict) or
                not isinstance(s.get("status"), str) for s in subscriptions)):
            raise RemovalRefusal("stripe_unavailable", 503)
        if checkouts:
            raise RemovalRefusal("open_checkout")
        if any(s["status"] not in ("canceled", "incomplete_expired") for s in subscriptions):
            raise RemovalRefusal("live_stripe_subscription")

    async def _discover(self, user, links):
        if links and self.settings.REMOVAL_GRAPH_TENANT_ID != self.settings.ENTRA_TENANT_ID:
            raise RemovalRefusal("identity_ambiguous")
        try:
            objects = await self.graph.discover(normalize_email(user.email), [link.provider_user_id for link in links])
        except GraphError as exc:
            raise RemovalRefusal(exc.reason, 409 if exc.reason == "identity_ambiguous" else 503) from None
        foreign = await self._rows(ExternalIdentity, and_(
            ExternalIdentity.provider == ExternalProvider.ENTRA_EXTERNAL,
            ExternalIdentity.provider_user_id.in_(objects), ExternalIdentity.user_id != user.id))
        if foreign:
            raise RemovalRefusal("identity_ambiguous")
        return objects

    async def preview(self, email, product):
        await self._transaction()
        try:
            await self._product(product)
            user = await self.session.scalar(select(User).where(User.normalized_email == normalize_email(email)))
            if user is None:
                raise RemovalRefusal("user_not_found", 404)
            memberships = (await self.session.execute(select(Membership).where(Membership.user_id == user.id))).scalars().all()
            if len(memberships) != 1:
                raise RemovalRefusal("other_memberships")
            user_id = user.id
            # An existing operation is always locked before its target parents.
            existing = await self._rows(AccountRemovalOperation, and_(
                AccountRemovalOperation.user_id == user_id, AccountRemovalOperation.state.in_(("preview", "running"))))
            data = await self._scope(user_id, memberships[0].org_id)
            user, org, members, subs, links, apps, scope = data
            customer = await self._validate(*data[:6], product)
            now = utcnow()
            if existing and (existing[0].state != "preview" or existing[0].prepare_state != "pending" or
                             existing[0].preview_expires_at > now):
                raise RemovalRefusal("operation_exists", operation_id=str(existing[0].id))
            await self._billing(customer)
            objects = await self._discover(user, links)
            if existing:
                await self.session.execute(delete(AccountRemovalOperation).where(AccountRemovalOperation.id == existing[0].id))
            op = AccountRemovalOperation(id=uuid.uuid4(), product=product, state="preview", created_at=now,
                updated_at=now, preview_expires_at=now + timedelta(minutes=15), user_id=user.id, org_id=org.id,
                email=user.email, normalized_email=user.normalized_email, stripe_customer_id=customer,
                entra_tenant_id=self.settings.REMOVAL_GRAPH_TENANT_ID, scope_snapshot=scope,
                entra_objects=[{"object_id": oid, "state": "pending", "outcome": None,
                                "started_at": None, "finished_at": None} for oid in objects])
            self.session.add(op)
            await self.session.flush()
            answer = {"operation_id": str(op.id), "product": product, "state": "preview",
                      "preview_expires_at": stamp(op.preview_expires_at), "steps": self.steps(op),
                      "target": {"user_id": str(user.id), "email": user.email,
                        "organisation": {"id": str(org.id), "name": org.name}, "member_count": 1,
                        "plan": "lite", "entra_tenant_id": str(op.entra_tenant_id), "entra_object_ids": objects}}
            await self.session.commit()
            return answer
        except IntegrityError:
            await self.session.rollback()
            existing = await self.session.scalar(select(AccountRemovalOperation).where(
                AccountRemovalOperation.user_id == user_id, AccountRemovalOperation.state.in_(("preview", "running"))))
            if existing:
                raise RemovalRefusal("operation_exists", operation_id=str(existing.id)) from None
            raise RemovalRefusal("storage_unavailable", 503) from None
        except SQLAlchemyError:
            await self.session.rollback()
            raise RemovalRefusal("storage_unavailable", 503) from None

    def steps(self, op):
        return {s: {"state": getattr(op, s + "_state"), "outcome": getattr(op, s + "_outcome"),
                    "started_at": stamp(getattr(op, s + "_started_at")),
                    "finished_at": stamp(getattr(op, s + "_finished_at"))} for s in STAGES}

    def view(self, op):
        result = {"operation_id": str(op.id), "product": op.product, "state": op.state,
                  "created_at": stamp(op.created_at), "preview_expires_at": stamp(op.preview_expires_at),
                  "completed_at": stamp(op.completed_at), "steps": self.steps(op),
                  "next": next((s for s in STAGES if getattr(op, s + "_state") != "done"), None)}
        if op.state != "complete":
            result["target"] = {"user_id": str(op.user_id), "org_id": str(op.org_id)}
            result["prepared_at"] = stamp(op.prepare_finished_at)
        return result

    def _expiry(self, op):
        if op.state == "preview" and op.prepare_state != "done" and op.preview_expires_at <= utcnow():
            raise RemovalRefusal("preview_expired")

    async def status(self, operation_id):
        op = await self._operation(operation_id)
        self._expiry(op)
        return self.view(op)

    async def _recheck(self, op, prepared):
        data = await self._scope(op.user_id, op.org_id)
        user, org, members, subs, links, apps, scope = data
        expected_scope = copy.deepcopy(op.scope_snapshot)
        if prepared:
            # Preparation owns only these changes. Check its expected effects,
            # rather than comparing the inactive user to the original snapshot.
            if user.is_active or await self.session.scalar(select(RefreshToken.id).where(
                    RefreshToken.user_id == op.user_id, RefreshToken.revoked_at.is_(None)).limit(1)):
                raise RemovalRefusal("target_changed")
            expected_scope["user_is_active"] = False
            expected_scope["user_updated_at"] = stamp(op.prepare_finished_at)
        if (scope != expected_scope or user.email != op.email or user.normalized_email != op.normalized_email or
                self.settings.REMOVAL_GRAPH_TENANT_ID != str(op.entra_tenant_id)):
            raise RemovalRefusal("target_changed")
        customer = await self._validate(*data[:6], op.product)
        if customer != op.stripe_customer_id:
            raise RemovalRefusal("target_changed")
        await self._billing(customer)
        if not prepared:
            objects = await self._discover(user, links)
            if objects != [o["object_id"] for o in op.entra_objects]:
                raise RemovalRefusal("target_changed")
        return user

    def _start(self, op, stage, at):
        if getattr(op, stage + "_started_at") is None:
            setattr(op, stage + "_started_at", at)
        op.updated_at = at

    def _done(self, op, stage):
        now = utcnow()
        self._start(op, stage, now)
        setattr(op, stage + "_state", "done")
        setattr(op, stage + "_outcome", SUCCESS[stage])
        setattr(op, stage + "_finished_at", now)

    async def _prepare(self, op):
        self._expiry(op)
        user = await self._recheck(op, False)
        self._start(op, "prepare", utcnow())
        user.is_active = False
        await TokenService(self.session, self.settings).revoke_all_tokens_for_user(str(op.user_id))
        op.state = "running"
        self._done(op, "prepare")
        user.updated_at = op.prepare_finished_at
        await self.session.commit()

    def _inventory(self, op):
        uid, oid, email = op.user_id, op.org_id, op.normalized_email
        return (
            (AuditEvent, or_(AuditEvent.user_id == uid, AuditEvent.org_id == oid)),
            (VerificationToken, or_(VerificationToken.user_id == uid, and_(VerificationToken.user_id.is_(None),
                func.lower(func.trim(VerificationToken.email)) == email))),
            (Invitation, or_(Invitation.org_id == oid, Invitation.inviter_user_id == uid,
                func.lower(func.trim(Invitation.email)) == email)),
            (Credential, Credential.user_id == uid), (RefreshToken, RefreshToken.user_id == uid),
            (ExternalIdentity, ExternalIdentity.user_id == uid),
            (Membership, or_(Membership.user_id == uid, Membership.org_id == oid)),
            (Subscription, Subscription.org_id == oid), (Application, Application.org_id == oid),
            (User, User.id == uid), (Organization, Organization.id == oid),
        )

    async def _delete_uam(self, op):
        await self._recheck(op, True)
        self._start(op, "uam_delete", utcnow())
        predicates = self._inventory(op)
        for model, predicate in predicates:
            result = await self.session.execute(delete(model).where(predicate).execution_options(synchronize_session=False))
            if result.rowcount < 0:
                raise RemovalStorageError()
        await self.session.flush()
        for model, predicate in predicates:
            if await self.session.scalar(select(func.count()).select_from(model).where(predicate)):
                raise RemovalStorageError()
        self._done(op, "uam_delete")
        await self.session.commit()

    async def _entra(self, operation_id, op):
        # The caller already holds the operation lock. Reacquire only after
        # committing an object's result, without discarding the locked read.
        while True:
            if op.entra_delete_state == "done":
                return
            self.graph.configured()
            if self.settings.REMOVAL_GRAPH_TENANT_ID != str(op.entra_tenant_id):
                raise GraphError("graph_unconfigured")
            self._start(op, "entra_delete", utcnow())
            objects = copy.deepcopy(op.entra_objects)
            obj = next((o for o in objects if o["state"] != "done"), None)
            if obj is None:
                self._done(op, "entra_delete")
                await self.session.commit()
                return
            obj["started_at"] = obj["started_at"] or stamp(utcnow())
            try:
                outcome = await self.graph.delete_confirmed(obj["object_id"])
            except GraphError as exc:
                obj.update(state="failed", outcome=exc.reason, finished_at=None)
                op.entra_objects = objects
                op.entra_delete_state, op.entra_delete_outcome = "failed", exc.reason
                await self.session.commit()
                raise
            obj.update(state="done", outcome=outcome, finished_at=stamp(utcnow()))
            op.entra_objects = objects
            await self.session.commit()
            await self._transaction()
            op = await self._operation(operation_id)

    async def _failure(self, operation_id, stage, reason, started):
        await self.session.rollback()
        await self._transaction()
        op = await self._operation(operation_id)
        if getattr(op, stage + "_state") != "done":
            self._start(op, stage, started)
            setattr(op, stage + "_state", "failed")
            setattr(op, stage + "_outcome", reason)
            await self.session.commit()
        return op

    async def execute(self, operation_id):
        stage, started = "prepare", utcnow()
        try:
            await self._transaction()
            op = await self._operation(operation_id)
            if op.state == "complete":
                return self.view(op)
            if op.prepare_state != "done":
                await self._prepare(op)
                await self._transaction()
                op = await self._operation(operation_id)
            stage, started = "uam_delete", utcnow()
            if op.uam_delete_state != "done":
                await self._delete_uam(op)
                await self._transaction()
                op = await self._operation(operation_id)
            stage, started = "entra_delete", utcnow()
            await self._entra(operation_id, op)
        except (SQLAlchemyError, RemovalStorageError, GraphError) as exc:
            reason = exc.reason if isinstance(exc, GraphError) else "storage_unavailable"
            await self._failure(operation_id, stage, reason, started)
            raise RemovalRefusal(reason, 503, operation_id) from None
        op = await self._operation(operation_id)
        return self.view(op)

    def _proof(self, operation_id, op, body, proof_time, proof):
        key = self.settings.REMOVAL_PRODUCT_PROOF_KEYS.get(op.product)
        proof_valid = bool(key and len(key.encode()) >= 32 and body.product == op.product and
                     proof_time and re.fullmatch(r"[0-9]{1,12}", proof_time) and proof and
                     re.fullmatch(r"[0-9a-f]{64}", proof))
        if proof_valid:
            proof_valid = abs(time.time() - int(proof_time)) <= 120
            message = "\n".join((operation_id, body.product, body.outcome, body.finished_at, proof_time))
            expected = hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()
            proof_valid = proof_valid and hmac.compare_digest(expected, proof)
        if not proof_valid:
            raise HTTPException(403, detail="Invalid removal proof")

    async def complete(self, operation_id, body, proof_time, proof):
        await self._transaction()
        op = await self._operation(operation_id)
        self._proof(operation_id, op, body, proof_time, proof)
        if op.state == "complete":
            raise RemovalRefusal("operation_complete")
        finished = datetime.fromisoformat(body.finished_at.replace("Z", "+00:00"))
        if finished > utcnow() or (op.prepare_finished_at and finished < op.prepare_finished_at):
            raise RemovalRefusal("target_changed")
        if any(getattr(op, stage + "_state") != "done" for stage in STAGES[:3]):
            raise RemovalRefusal("predecessor_incomplete")
        attempted_at = utcnow()
        try:
            self._done(op, "core_erase")
            op.core_erase_finished_at = finished
            op.core_erase_started_at = min(op.core_erase_started_at, finished)
            op.state, op.completed_at = "complete", utcnow()
            op.user_id = None
            op.org_id = None
            op.email = None
            op.normalized_email = None
            op.stripe_customer_id = None
            op.entra_tenant_id = None
            op.scope_snapshot = None
            op.entra_objects = None
            await self.session.commit()
        except SQLAlchemyError:
            op = await self._failure(operation_id, "core_erase", "storage_unavailable", attempted_at)
            if op.state != "complete":
                raise RemovalRefusal("storage_unavailable", 503, operation_id) from None
        return self.view(op)
