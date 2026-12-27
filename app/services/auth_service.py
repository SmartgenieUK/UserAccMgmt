from __future__ import annotations

import hashlib
import hmac
import logging
import time
import uuid
from datetime import datetime
from typing import NoReturn

from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.orm import selectinload
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import AuthError, ConflictError, ValidationError
from app.core.hooks import HookManager
from app.models import User, Credential, Membership, Organization, Role
from app.security.hashing import hash_password, verify_password
from app.security.permissions import resolve_scopes
from app.services.token_service import TokenService
from app.services.email_service import EmailService
from app.services.audit_service import AuditService
from app.services.oauth_service import MAX_VERIFY_ATTEMPTS
from app.utils.security import normalize_email
from app.utils.time import utcnow
from app.services.org_service import available_slug
from app.services.rate_limit_service import count_hit, limit_emails

logger = logging.getLogger("app.auth")


class AuthService:
    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        hooks: HookManager,
        token_service: TokenService,
        email_service: EmailService,
        audit_service: AuditService,
        redis=None,
    ):
        self.session = session
        self.settings = settings
        self.hooks = hooks
        self.token_service = token_service
        self.email_service = email_service
        self.audit_service = audit_service
        self.redis = redis

    async def register(self, email: str, password: str, display_name: str | None, org_name: str | None) -> None:
        normalized = normalize_email(email)
        existing = await self.session.execute(select(User).where(User.normalized_email == normalized))
        if existing.scalar_one_or_none():
            raise ConflictError("Email already registered", code="email_exists")

        await self.hooks.run_email_domain_checks(email)
        await self.hooks.run_password_policy(password)
        await limit_emails(self.redis, self.settings, normalized)

        user = User(
            email=email,
            normalized_email=normalized,
            display_name=display_name,
            is_verified=False,
            custom_schema_version=self.settings.PROFILE_SCHEMA_VERSION,
        )
        self.session.add(user)
        await self.session.flush()

        credential = Credential(user_id=user.id, password_hash=hash_password(password))
        self.session.add(credential)

        org = await self._create_default_org(user, org_name)
        self.session.add(Membership(user_id=user.id, org_id=org.id, role=Role.ADMIN))

        otp = self.email_service.generate_otp()
        await self._store_otp(normalized, otp, "email_verify")

        await self.audit_service.log_event(
            action="user_registered",
            user_id=str(user.id),
            org_id=str(org.id),
        )

        await self.session.commit()
        await self.email_service.send_verification_email(user.email, otp)

    async def resend_verification(self, email: str) -> None:
        normalized = normalize_email(email)
        result = await self.session.execute(select(User).where(User.normalized_email == normalized))
        user = result.scalar_one_or_none()
        if not user or user.is_verified:
            return  # Silent return to avoid user enumeration
        await limit_emails(self.redis, self.settings, normalized)
        otp = self.email_service.generate_otp()
        await self._store_otp(normalized, otp, "email_verify")
        await self.session.commit()
        await self.email_service.send_verification_email(user.email, otp)

    async def verify_email(self, email: str, otp: str, address: str) -> None:
        normalized = normalize_email(email)
        await self._verify_otp(normalized, otp, "email_verify")
        result = await self.session.execute(select(User).where(User.normalized_email == normalized))
        user = result.scalar_one_or_none()
        if not user:
            raise ValidationError("User not found", code="user_not_found")
        user.is_verified = True
        await self.audit_service.log_event(action="email_verified", user_id=str(user.id))
        await self.session.commit()
        await self._clear_password_tries(normalized, address)  # tries made before the account existed

    async def login(self, email: str, password: str, org_id: str | None, ip: str | None, user_agent: str | None, address: str):
        normalized = normalize_email(email)
        locks = await self._count_password_try(normalized, address)
        result = await self.session.execute(
            select(User).options(selectinload(User.credential)).where(User.normalized_email == normalized)
        )
        user = result.scalar_one_or_none()
        if not user or not user.credential:
            await self._refuse_password(locks, normalized)
        if not user.is_verified:
            await self._clear_password_tries(normalized, address)  # no password was checked, so nothing was guessed
            raise AuthError("Email not verified", code="email_not_verified")

        credential = user.credential
        # A disabled person gets the wrong-password answer, so the reply never says the account is disabled.
        if not verify_password(password, credential.password_hash) or not user.is_active:
            await self._refuse_password(locks, normalized, str(user.id))

        await self._clear_password_tries(normalized, address)
        if not await self._lock_if_password_is_still(user, credential.password_hash):
            raise AuthError("Invalid credentials", code="invalid_credentials")
        credential.last_login_at = utcnow()

        membership = await self._resolve_membership(user.id, org_id)
        scopes = resolve_scopes(membership.role)
        access_token, expires_in = await self.token_service.create_access_token(
            user_id=str(user.id),
            email=user.email,
            role=membership.role.value,
            org_id=str(membership.org_id),
            scopes=scopes,
        )
        refresh_token = await self.token_service.create_refresh_token(str(user.id), ip, user_agent)

        await self.audit_service.log_event(action="login_success", user_id=str(user.id), org_id=str(membership.org_id))
        await self.session.commit()

        return access_token, refresh_token, expires_in

    async def refresh(self, refresh_token: str, org_id: uuid.UUID | None, ip: str | None, user_agent: str | None):
        new_refresh = await self.token_service.rotate_refresh_token(refresh_token, ip, user_agent)
        refresh_obj = await self.token_service.verify_refresh_token(new_refresh)

        user = await self.session.get(User, refresh_obj.user_id)
        if not user.is_active:
            raise AuthError("Invalid refresh token", code="refresh_invalid")
        # Not a member: this raises before the commit, so the rotation rolls back and the caller's token still works.
        membership = await self._resolve_membership(user.id, org_id)
        scopes = resolve_scopes(membership.role)
        access_token, expires_in = await self.token_service.create_access_token(
            user_id=str(user.id),
            email=user.email,
            role=membership.role.value,
            org_id=str(membership.org_id),
            scopes=scopes,
        )
        await self.session.commit()
        return access_token, new_refresh, expires_in

    async def logout(self, refresh_token: str) -> None:
        await self.token_service.revoke_refresh_token(refresh_token)
        await self.session.commit()

    async def request_password_reset(self, email: str) -> None:
        normalized = normalize_email(email)
        result = await self.session.execute(select(User).where(User.normalized_email == normalized))
        user = result.scalar_one_or_none()
        if not user:
            return
        await limit_emails(self.redis, self.settings, normalized)
        otp = self.email_service.generate_otp()
        await self._store_otp(normalized, otp, "password_reset")
        await self.session.commit()
        await self.email_service.send_password_reset_email(user.email, otp)

    async def confirm_password_reset(self, email: str, otp: str, new_password: str, address: str) -> None:
        await self.hooks.run_password_policy(new_password)
        normalized = normalize_email(email)
        await self._verify_otp(normalized, otp, "password_reset")
        result = await self.session.execute(select(User).where(User.normalized_email == normalized))
        user = result.scalar_one_or_none()
        if not user:
            raise ValidationError("User not found", code="user_not_found")
        password_hash = hash_password(new_password)
        # Locked before the change is timed: a sign-in under way is refused only if it is older than the change.
        user = await self.token_service.lock_user(user.id)
        # The code proves this address only, so not if the account moved to another meanwhile, and not for a disabled person.
        if not user or not user.is_active or user.normalized_email != normalized:
            raise ValidationError("User not found", code="user_not_found")
        if user.credential:
            user.credential.password_hash = password_hash
            user.credential.password_changed_at = utcnow()
        else:  # an Entra-only account: the emailed code proves the address, as for any reset, so set a first password
            user.credential = Credential(user_id=user.id, password_hash=password_hash, password_changed_at=utcnow())
        await self.token_service.revoke_all_tokens_for_user(str(user.id))
        await self.audit_service.log_event(action="password_reset", user_id=str(user.id))
        await self.session.commit()
        await self._clear_password_tries(normalized, address)  # the emailed code proved who this is, so it also unlocks

    async def change_password(self, user: User, current_password: str, new_password: str, address: str) -> None:
        await self._check_current_password(user, current_password, address)
        await self.hooks.run_password_policy(new_password)
        checked, password_hash = user.credential.password_hash, hash_password(new_password)
        if not await self._lock_if_password_is_still(user, checked):
            raise AuthError("Invalid current password", code="invalid_password")
        user.credential.password_hash = password_hash
        user.credential.password_changed_at = utcnow()
        await self.token_service.revoke_all_tokens_for_user(str(user.id))
        await self.audit_service.log_event(action="password_changed", user_id=str(user.id))
        await self.session.commit()

    async def request_email_change(self, user: User, new_email: str, current_password: str, address: str) -> None:
        asked = utcnow()  # before the password is checked, so that a new password set meanwhile counts as later
        await self._check_current_password(user, current_password, address)
        normalized = normalize_email(new_email)
        existing = await self.session.execute(select(User).where(User.normalized_email == normalized))
        if existing.scalar_one_or_none():
            raise ConflictError("Email already in use", code="email_exists")

        await self.hooks.run_email_domain_checks(new_email)
        await limit_emails(self.redis, self.settings, normalized)
        otp = self.email_service.generate_otp()
        # Store OTP keyed by new email, with user_id in the value for lookup
        await self._store_otp(normalized, otp, "email_change", extra={"user_id": str(user.id), "asked": asked.isoformat()})
        await self.session.commit()
        await self.email_service.send_email_change_email(new_email, otp)

    async def confirm_email_change(self, new_email: str, otp: str) -> None:
        normalized = normalize_email(new_email)
        data = await self._verify_otp(normalized, otp, "email_change", return_data=True)
        user_id = data.get("user_id") if data else None
        if not user_id or not data.get("asked"):  # a code from a version before this one has no time: ask again
            raise ValidationError("Invalid email change token", code="email_change_invalid")
        user = await self.token_service.lock_user(uuid.UUID(user_id), new_address=True)
        credential = user and await self.session.scalar(select(Credential).where(Credential.user_id == user.id))
        changed = credential and credential.password_changed_at
        # Like every sign-in, it ends when the password is set or changed, or the person is switched off.
        if not credential or not user.is_active or changed and changed >= datetime.fromisoformat(data["asked"]):
            raise ValidationError("Invalid email change token", code="email_change_invalid")
        user.email = new_email
        user.normalized_email = normalized
        user.is_verified = True
        await self.audit_service.log_event(action="email_changed", user_id=str(user.id))
        await self.session.commit()

    async def _resolve_membership(self, user_id: str, org_id: str | None) -> Membership:
        # A switched-off organization counts as no membership.
        memberships = (
            select(Membership)
            .join(Organization, Organization.id == Membership.org_id)
            .where(Membership.user_id == user_id, Organization.is_active.is_(True))
        )
        if org_id:
            result = await self.session.execute(memberships.where(Membership.org_id == org_id))
            membership = result.scalar_one_or_none()
            if not membership:
                raise AuthError("No membership for organization", code="org_membership_missing")
            return membership
        # Default org for a multi-org user: the earliest membership (plan D2, 2026-09-14).
        result = await self.session.execute(memberships.order_by(Membership.created_at, Membership.id))
        membership = result.scalars().first()
        if not membership:
            raise AuthError("No organization membership", code="org_membership_missing")
        return membership

    @staticmethod
    def _password_try_keys(normalized_email: str, address: str, period: int) -> tuple[str, str]:
        return f"password_tries:{normalized_email}:{address}", f"password_tries:{normalized_email}:all:{int(time.time()) // period}"

    async def _count_password_try(self, normalized_email: str, address: str) -> str | None:
        """Count a sign-in try before anything is checked, so guesses sent together cannot get past the lock.

        LOCKOUT_THRESHOLD tries lock the email for the address they came from, so a stranger cannot keep the real
        person out. Ten times that, from any addresses, locks it for everyone, so guesses cannot be spread out.
        Every email typed is counted, so the answers do not show whether it has an account. A try during a lock does
        not extend it. Returns who this try locks out if it is wrong: "address", "everyone" or None.
        """
        if not self.redis:
            return None
        period, limit = self.settings.LOCKOUT_DURATION_MINUTES * 60, self.settings.LOCKOUT_THRESHOLD
        mine, everyone = self._password_try_keys(normalized_email, address, period)
        if int(await self.redis.get(everyone) or 0) >= limit * 10:  # before counting it against this address
            raise AuthError("Account locked. Try later.", code="account_locked")
        locks = None
        for key, most, who in ((mine, limit, "address"), (everyone, limit * 10, "everyone")):
            tries = await count_hit(self.redis, key, period)
            if tries > most:
                raise AuthError("Account locked. Try later.", code="account_locked")
            await self.redis.expire(key, period)
            if tries == most:
                locks = who
        return locks

    async def _clear_password_tries(self, normalized_email: str, address: str) -> None:
        if not self.redis:
            return
        try:
            for key in self._password_try_keys(normalized_email, address, self.settings.LOCKOUT_DURATION_MINUTES * 60):
                await self.redis.delete(key)
        except RedisError as exc:  # what the person asked for is done; the counts end by themselves
            logger.error("redis unavailable, password tries not cleared: %s", type(exc).__name__)

    async def _refuse_password(
        self, locks: str | None, normalized_email: str, user_id: str | None = None,
        action: str = "login_failed",
        detail: str = "Invalid credentials", code: str = "invalid_credentials",
    ) -> NoReturn:
        # Commit before raising: the session closes without committing. An address with no account is hashed, never stored.
        about = {} if user_id else {"email_hash": hashlib.sha256(normalized_email.encode()).hexdigest()}
        await self.audit_service.log_event(action=action, user_id=user_id, metadata=about)
        if locks:
            await self.audit_service.log_event(action="account_locked", user_id=user_id, metadata={**about, "locked_for": locks})
        await self.session.commit()
        raise AuthError(detail, code=code)

    async def _lock_if_password_is_still(self, user: User, checked_hash: str) -> bool:
        """False if a reset, or a switch-off, finished after the password was checked. The person is locked before
        anything about them is changed, here and everywhere else: in another order, two requests can block each other."""
        locked = await self.token_service.lock_user(user.id)
        now = await self.session.scalar(select(Credential.password_hash).where(Credential.user_id == user.id))
        return locked is not None and locked.is_active and now == checked_hash

    async def _check_current_password(self, user: User, password: str, address: str) -> None:
        """A signed-in person's password, counted with sign-in tries, so a stolen login cannot be used to guess it."""
        if not user.credential:  # made through Entra, Microsoft or Google: there is no password to check
            raise AuthError("Invalid current password", code="invalid_password")
        await self.session.commit()  # gives the database connection back while Redis is asked
        locks = await self._count_password_try(user.normalized_email, address)
        if not verify_password(password, user.credential.password_hash):
            await self._refuse_password(
                locks, user.normalized_email, str(user.id),
                "current_password_failed", "Invalid current password", "invalid_password",
            )
        await self._clear_password_tries(user.normalized_email, address)

    async def _store_otp(self, key: str, otp: str, purpose: str, extra: dict | None = None) -> None:
        import json
        redis_key = f"otp:{purpose}:{key}"
        value = {"otp": otp}
        if extra:
            value.update(extra)
        if self.redis:
            await self.redis.setex(redis_key, self.settings.OTP_EXPIRE_MINUTES * 60, json.dumps(value))
            await self.redis.delete(f"{redis_key}:attempts")  # a new code gets its own tries

    async def _verify_otp(self, key: str, otp: str, purpose: str, return_data: bool = False):
        import json
        redis_key = f"otp:{purpose}:{key}"
        if not self.redis:
            raise ValidationError("OTP verification unavailable", code="otp_unavailable")
        raw = await self.redis.get(redis_key)
        if not raw:
            raise ValidationError("Invalid or expired code", code="otp_invalid")
        # Count the try before comparing, so parallel guesses cannot get past the limit.
        attempts = await count_hit(self.redis, f"{redis_key}:attempts", self.settings.OTP_EXPIRE_MINUTES * 60)
        data = json.loads(raw)
        if attempts > MAX_VERIFY_ATTEMPTS or not hmac.compare_digest(otp.encode(), data["otp"].encode()):
            if attempts >= MAX_VERIFY_ATTEMPTS:
                await self.redis.delete(redis_key)
            raise ValidationError("Invalid or expired code", code="otp_invalid")
        if not await self.redis.delete(redis_key):  # a concurrent request already used it
            raise ValidationError("Invalid or expired code", code="otp_invalid")
        if return_data:
            return data

    async def _create_default_org(self, user: User, org_name: str | None) -> Organization:
        name = org_name or f"{user.display_name or user.email}'s Org"
        org = Organization(name=name, slug=await available_slug(self.session, name))
        self.session.add(org)
        await self.session.flush()
        return org
