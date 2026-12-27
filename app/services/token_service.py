from __future__ import annotations

import base64
import hashlib
import hmac
import uuid
from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import AuthError
from app.models import Membership, RefreshToken, User
from app.security.hashing import hash_token, verify_token
from app.security.jwt import create_access_token
from app.security.permissions import PLATFORM_ADMIN, resolve_scopes
from app.utils.security import generate_token_secret, split_token
from app.utils.time import utcnow


# An app's sign-in ends after this long unused. A token already swapped still answers with the same next one for a
# minute, because two processes can share a sign-in, or one can stop before it has saved the answer.
APP_REFRESH_DAYS = 90
APP_REPEAT_SECONDS = 60


class TokenService:
    def __init__(self, session: AsyncSession, settings: Settings):
        self.session = session
        self.settings = settings

    async def create_access_token(self, user_id: str, email: str, role: str, org_id: str, scopes: list[str]):
        scopes = [s for s in scopes if s != PLATFORM_ADMIN]
        if str(user_id) in self.settings.PLATFORM_OPERATOR_USER_IDS:
            scopes.append(PLATFORM_ADMIN)
        token, expires_in = create_access_token(
            settings=self.settings,
            subject=str(user_id),
            email=email,
            role=role,
            org_id=org_id,
            scopes=scopes,
        )
        return token, expires_in

    async def create_pair(self, user: User, membership: Membership) -> tuple[str, str, int]:
        user = await self.lock_user(user.id)
        if user is None or not user.is_active:  # switched off or removed since the caller looked
            raise AuthError("Invalid or expired sign-in", code="oauth_state_invalid")
        access_token, expires_in = await self.create_access_token(
            user_id=str(user.id),
            email=user.email,
            role=membership.role.value,
            org_id=str(membership.org_id),
            scopes=resolve_scopes(membership.role),
        )
        return access_token, await self.create_refresh_token(str(user.id), None, None), expires_in

    async def create_refresh_token(self, user_id: str, ip: str | None, user_agent: str | None) -> str:
        token_id = uuid.uuid4()
        secret = generate_token_secret(32)
        token_hash = hash_token(secret)
        expires_at = utcnow() + timedelta(days=self.settings.REFRESH_TOKEN_EXPIRE_DAYS)
        refresh = RefreshToken(
            id=token_id,
            user_id=user_id,
            token_hash=token_hash,
            expires_at=expires_at,
            ip_address=ip,
            user_agent=user_agent,
        )
        self.session.add(refresh)
        await self.session.flush()
        return f"{token_id}.{secret}"

    async def _find(self, token: str, client_id: str | None) -> RefreshToken:
        """The row for this token, in date and never ended. An app's token is no use to the portal, nor the reverse."""
        try:
            token_id_str, secret = split_token(token)
            token_id = uuid.UUID(token_id_str)
        except ValueError:
            raise AuthError("Invalid refresh token", code="refresh_invalid")
        result = await self.session.execute(select(RefreshToken).where(RefreshToken.id == token_id))
        refresh = result.scalar_one_or_none()
        if not refresh or refresh.client_id != client_id:
            raise AuthError("Invalid refresh token", code="refresh_invalid")
        if refresh.revoked_at is not None or refresh.expires_at <= utcnow():
            raise AuthError("Refresh token expired or revoked", code="refresh_expired")
        if not verify_token(self._app_secret(secret) if client_id else secret, refresh.token_hash):
            raise AuthError("Invalid refresh token", code="refresh_invalid")
        return refresh

    async def verify_refresh_token(self, token: str) -> RefreshToken:
        return await self._find(token, None)

    def _keyed(self, purpose: str, value: str) -> bytes:
        return hmac.new(self.settings.SECRET_KEY.encode(), f"{purpose}:{value}".encode(), hashlib.sha512).digest()

    def _app_secret(self, secret: str) -> str:
        """What is hashed for an app's token. A version of this service from before app tokens hashes the bare secret,
        so it can never match one, whatever its holder sends: only the server can make this value."""
        return self._keyed("app-refresh", secret).hex()

    async def create_app_refresh_token(self, user_id: uuid.UUID, client_id: str, token: str | None = None) -> str:
        token = token or f"{uuid.uuid4()}.{generate_token_secret(32)}"
        token_id, secret = split_token(token)
        self.session.add(RefreshToken(
            id=uuid.UUID(token_id), user_id=user_id, token_hash=hash_token(self._app_secret(secret)), client_id=client_id,
            resource=self.settings.ACCOUNT_RESOURCE, expires_at=utcnow() + timedelta(days=APP_REFRESH_DAYS),
        ))
        await self.session.flush()
        return token

    async def rotate_app_refresh_token(self, token: str, client_id: str) -> tuple[User, str]:
        """Swap an app's token for its one successor. The successor is worked out from the token itself, so asking
        again gives the same one without our keeping it in a readable form."""
        refresh = await self._find(token, client_id)
        # The person's row is locked first, here and in revoke_all_tokens_for_user, so ending every sign-in cannot
        # miss a successor that is being made at the same moment.
        user = await self.lock_user(refresh.user_id)
        if user is None or not user.is_active:
            raise AuthError("Invalid refresh token", code="refresh_invalid")
        await self.session.refresh(refresh)
        if refresh.revoked_at is not None or refresh.resource != self.settings.ACCOUNT_RESOURCE:
            raise AuthError("Invalid refresh token", code="refresh_invalid")
        digest = self._keyed("next-refresh", f"{refresh.id}.{split_token(token)[1]}")
        secret = base64.urlsafe_b64encode(digest[16:48]).rstrip(b"=").decode()
        successor = f"{uuid.UUID(bytes=digest[:16], version=4)}.{secret}"
        now = utcnow()
        if refresh.rotated_at is None:
            refresh.rotated_at = refresh.last_used_at = now
            await self.create_app_refresh_token(refresh.user_id, client_id, successor)
        elif refresh.rotated_at < now - timedelta(seconds=APP_REPEAT_SECONDS):
            raise AuthError("Refresh token expired or revoked", code="refresh_expired")
        return user, successor

    async def lock_user(self, user_id, *, new_address: bool = False) -> User | None:
        """THE LOCK ORDER, for everything that changes a person or how they sign in: the person first (here), then their
        workspace, then its subscription, then passwords, sign-ins and the rest. Two requests that follow it wait for each
        other; in another order each can hold what the other needs, and PostgreSQL ends one with an error. After changing
        any of this, run scripts/check_locks.py: the tests use SQLite, which cannot show it.

        FOR NO KEY UPDATE: holders exclude each other, but rows that only point at the person (audit, sign-ins) can still
        be written, so a checkout that holds the workspace is not blocked by a sign-in waiting for that workspace.
        Changing the address needs the full lock, so say so here: strengthening it later could block both.
        """
        return (
            await self.session.execute(
                select(User).where(User.id == user_id).with_for_update(key_share=not new_address)
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()

    async def rotate_refresh_token(self, token: str, ip: str | None, user_agent: str | None) -> str:
        refresh = await self.verify_refresh_token(token)
        await self.lock_user(refresh.user_id)  # first, as everywhere: another order can deadlock with a password reset
        await self.session.refresh(refresh)
        # Used by another renewal a moment ago (one time in both columns): still good, as both portals sign people out
        # when one of two is refused. Ended since the check above, by a reset or a sign-out: refused.
        if refresh.revoked_at is not None and refresh.revoked_at != refresh.last_used_at:
            raise AuthError("Refresh token expired or revoked", code="refresh_expired")
        refresh.revoked_at = refresh.last_used_at = utcnow()
        return await self.create_refresh_token(refresh.user_id, ip, user_agent)

    async def revoke_refresh_token(self, token: str) -> None:
        refresh = await self.verify_refresh_token(token)
        await self.session.execute(
            update(RefreshToken).where(RefreshToken.id == refresh.id).values(revoked_at=utcnow())
        )

    async def revoke_all_tokens_for_user(self, user_id: str) -> None:
        await self.lock_user(user_id)
        await self.session.execute(
            update(RefreshToken).where(RefreshToken.user_id == user_id).values(revoked_at=utcnow())
        )
