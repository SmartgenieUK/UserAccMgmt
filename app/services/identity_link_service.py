from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AuthError
from app.models import ExternalIdentity, Membership, Organization, User
from app.models.enums import ExternalProvider, Role
from app.utils.security import normalize_email
from app.services.org_service import available_slug


class IdentityLinkService:
    """Resolves an external identity to a local user, creating one just-in-time.

    Precedence: existing (provider, subject) link -> existing user by verified email (link it; an unverified
    email is refused) -> a new
    user with a personal org. This is the shared path for federated sign-in; the Entra claims provider (W3)
    is its first caller. Callers commit; this only adds/flushes.
    """

    def __init__(self, session: AsyncSession):
        self.session = session

    async def find_or_create_user(
        self,
        provider: ExternalProvider,
        provider_user_id: str,
        email: str,
        display_name: str | None = None,
        email_verified: bool = True,
    ) -> User:
        result = await self.session.execute(
            select(ExternalIdentity).where(
                ExternalIdentity.provider == provider,
                ExternalIdentity.provider_user_id == provider_user_id,
            )
        )
        identity = result.scalar_one_or_none()
        if identity:
            user = await self._locked(User.id == identity.user_id)
            if user is None:  # removed while we waited
                raise AuthError("Email not verified", code="identity_link_unverified")
            return user

        user = await self._user_for_address(email, display_name, email_verified)
        self.session.add(
            ExternalIdentity(
                user_id=user.id,
                provider=provider,
                provider_user_id=provider_user_id,
                email=email,
            )
        )
        await self._ensure_personal_org(user)
        await self.session.flush()
        return user

    async def find_or_create_by_code(self, email: str) -> User:
        """The person who has just proved, with an emailed code, that this mailbox is theirs. There is nothing to
        link: the mailbox is the key."""
        user = await self._user_for_address(email, None, True)
        await self._ensure_personal_org(user)
        await self.session.flush()
        return user

    async def _locked(self, condition) -> User | None:
        """Locked as TokenService.lock_user does, and before anything is written that points at them. If their address is
        being changed we wait, and then look by the address they have now."""
        return (
            await self.session.execute(
                select(User).where(condition).with_for_update(key_share=True).execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()

    async def _user_for_address(self, email: str, display_name: str | None, email_verified: bool) -> User:
        normalized = normalize_email(email)
        user = await self._locked(User.normalized_email == normalized)
        if user is not None and email_verified is not True:
            # Never attach a new identity to an existing account on an unverified email: that is an
            # account takeover (CR-208 certification F1). The OAuth callback verifies by one-time code first.
            raise AuthError("Email not verified", code="identity_link_unverified")
        if user is None:
            user = User(
                email=email,
                normalized_email=normalized,
                display_name=display_name,
                is_verified=email_verified,
            )
            self.session.add(user)
            await self.session.flush()
        elif email_verified and not user.is_verified:
            # An Entra-verified email is authoritative over an UNVERIFIED local account (which proves
            # nothing). Claim it, and DROP any untrusted local credential so a pre-registration squatter's
            # password cannot ride the victim's federated identity (review finding 2026-09-14, CRITICAL
            # account-takeover). delete-orphan on the credential relationship removes it on flush.
            user.is_verified = True
            user.credential = None
        return user

    async def find_linked_user(self, provider: ExternalProvider, provider_user_id: str) -> User | None:
        """The active user already linked to this (provider, subject), or None. Never creates or joins."""
        identity = (
            await self.session.execute(
                select(ExternalIdentity).where(
                    ExternalIdentity.provider == provider,
                    ExternalIdentity.provider_user_id == provider_user_id,
                )
            )
        ).scalar_one_or_none()
        user = await self.session.get(User, identity.user_id) if identity else None
        return user if user is not None and user.is_active else None

    async def _ensure_personal_org(self, user: User) -> None:
        existing = await self.session.execute(select(Membership).where(Membership.user_id == user.id))
        if existing.scalars().first():
            return
        name = f"{user.display_name or user.email}'s Org"
        org = Organization(name=name, slug=await available_slug(self.session, name))
        self.session.add(org)
        await self.session.flush()
        self.session.add(Membership(user_id=user.id, org_id=org.id, role=Role.ADMIN))
        await self.session.flush()

    async def primary_membership(self, user: User) -> Membership | None:
        # Earliest membership of an active org is the default (plan D2, 2026-09-14).
        result = await self.session.execute(
            select(Membership)
            .join(Organization, Organization.id == Membership.org_id)
            .where(Membership.user_id == user.id, Organization.is_active.is_(True))
            .order_by(Membership.created_at, Membership.id)
        )
        return result.scalars().first()
