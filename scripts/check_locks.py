"""Do two requests about one person ever block each other? Run after changing anything that locks or writes a person,
their password, their sign-ins or their workspace. SQLite, which the tests use, cannot show it.

    DATABASE_URL=postgresql+asyncpg://... python scripts/check_locks.py [rounds]

Needs an EMPTY PostgreSQL database that may be wiped: it refuses one that already has people in it. The order to keep is
written at TokenService.lock_user. Keep rounds to 8 or fewer: a pair's rounds run side by side, each
with its own person. Prints one line per pair and exits 1 if any round went wrong.
"""
from __future__ import annotations

import asyncio
import collections
import os
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("SECRET_KEY", "local-only-secret-key-of-32-characters")

from sqlalchemy import func, select  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.core.exceptions import AppError  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.models import Credential, ExternalIdentity, Membership, User  # noqa: E402
from app.models.enums import ExternalProvider  # noqa: E402
from app.services import auth_service, token_service  # noqa: E402
from app.services.audit_service import AuditService  # noqa: E402
from app.services.billing_service import BillingService  # noqa: E402
from app.services.email_service import EmailService  # noqa: E402
from app.services.identity_link_service import IdentityLinkService  # noqa: E402
from app.services.oauth_service import OAuthService  # noqa: E402
from app.services.removal_service import RemovalService  # noqa: E402
from app.services.token_service import TokenService  # noqa: E402
from app.services.user_service import UserService  # noqa: E402
from app.utils.time import utcnow  # noqa: E402

settings = get_settings().model_copy(update={"ACCOUNT_RESOURCE": "https://product.example.com"})
engine = create_async_engine(settings.DATABASE_URL, pool_size=20, connect_args={"server_settings": {"deadlock_timeout": "100ms"}})
Session = async_sessionmaker(engine, expire_on_commit=False)
# Passwords and tokens are hashed for real elsewhere; here that would only slow the rounds down.
auth_service.hash_password = token_service.hash_token = lambda secret: "h:" + secret
auth_service.verify_password = token_service.verify_token = lambda secret, stored: stored == "h:" + secret


class Auth(auth_service.AuthService):
    """The real one, without Redis: codes always match, and no tries are counted."""

    def __init__(self, session, code_data=None):
        self.code_data = code_data
        super().__init__(session, settings, self, TokenService(session, settings), EmailService(settings), AuditService(session, settings))

    async def run_password_policy(self, password):
        pass

    async def _count_password_try(self, *args):
        return None

    async def _clear_password_tries(self, *args):
        pass

    async def _verify_otp(self, *args, **kwargs):
        return self.code_data


class Person:
    count = 0

    async def make(self):
        Person.count += 1
        self.email = f"p{Person.count}@example.com"
        async with Session() as s:
            links = IdentityLinkService(s)
            user = await links.find_or_create_by_code(self.email)
            self.id, self.org = user.id, (await links.primary_membership(user)).org_id
            s.add(Credential(user_id=user.id, password_hash="h:old"))
            s.add(ExternalIdentity(user_id=user.id, provider=ExternalProvider.GOOGLE, provider_user_id=self.email, email=self.email))
            self.portal = await TokenService(s, settings).create_refresh_token(user.id, None, None)
            self.app = await TokenService(s, settings).create_app_refresh_token(user.id, "app")
            await s.commit()
        return self


async def sign_in(p):
    async with Session() as s:
        return (await Auth(s).login(p.email, "old", None, None, None, "address"))[1]


async def renew(p):
    async with Session() as s:
        token = await TokenService(s, settings).rotate_refresh_token(p.portal, None, None)
        await s.commit()
        return token


async def app_renew(p):
    async with Session() as s:
        _, token = await TokenService(s, settings).rotate_app_refresh_token(p.app, "app")
        await s.commit()
        return token


async def social(p, sub=None):
    """Google, already linked."""
    async with Session() as s:
        tokens, audit = TokenService(s, settings), AuditService(s, settings)
        service = OAuthService(s, settings, None, tokens, EmailService(settings), audit)
        return (await service._sign_in("google", sub or p.email, p.email, None, True))[1]


async def social_new(p):
    """Google, linked now because the address matches."""
    return await social(p, str(uuid.uuid4()))


async def sign_out(p):
    async with Session() as s:
        await Auth(s).logout(p.portal)


async def reset(p):
    async with Session() as s:
        await Auth(s).confirm_password_reset(p.email, "code", "new", "address")


async def change(p):
    async with Session() as s:
        await Auth(s).change_password(await s.get(User, p.id), "old", "changed", "address")


async def new_address(p):
    async with Session() as s:
        await Auth(s, {"user_id": str(p.id), "asked": utcnow().isoformat()}).confirm_email_change("new-" + p.email, "code")


async def switch_off(p):
    async with Session() as s:
        await UserService(s, settings, None).deactivate_user(await s.get(User, p.id))
        await s.commit()


async def remove(p):
    """The locks of account removal, then what its first step does with them."""
    async with Session() as s:
        user = (await RemovalService(s, settings, None)._scope(p.id, p.org))[0]
        user.is_active = False
        await TokenService(s, settings).revoke_all_tokens_for_user(str(p.id))
        await s.commit()


async def checkout(p):
    """The locks of starting a checkout, then its audit row, without Stripe."""
    async with Session() as s:
        await BillingService(s, settings, None, None)._lock(p.org, "devgenie")
        await AuditService(s, settings).log_event(action="checkout", user_id=str(p.id), org_id=str(p.org))
        await s.commit()


async def tester_code(p):
    async with Session() as s:
        await BillingService(s, settings, None, None)._tester_lock(p.id, p.org)
        await AuditService(s, settings).log_event(action="tester", user_id=str(p.id), org_id=str(p.org))
        await s.commit()


GIVES_TOKEN = (sign_in, renew, app_renew, social, social_new)
ENDS_ALL = (reset, change, switch_off, remove)


async def works(token):
    async with Session() as s:
        for client in (None, "app"):
            try:
                await TokenService(s, settings)._find(token, client)
                return True
            except AppError:
                pass
    return False


async def one_round(first, second, i):
    p = await Person().make()

    async def later(action, delay):
        await asyncio.sleep(delay)
        return await action(p)

    results = await asyncio.gather(
        later(first, 0.001 * (i % 6)), later(first, 0.001 * (i % 4)), later(second, 0.001 * (i % 5)), return_exceptions=True
    )
    errors = {("BLOCKED EACH OTHER" if "deadlock" in str(e).lower() else repr(e)[:90])
              for e in results if isinstance(e, Exception) and not isinstance(e, AppError)}
    if errors:
        return ", ".join(sorted(errors))
    # A social sign-in that finishes after a new password is a new, valid sign-in; after the other two it is not.
    valid = first in (social, social_new) and second in (reset, change)
    if second in ENDS_ALL and not valid and any([await works(r) for r in results[:2] if isinstance(r, str)]):
        return "A SIGN-IN SURVIVED"
    if second is reset and not isinstance(results[2], AppError):  # refused if the address moved first
        async with Session() as s:
            if await s.scalar(select(Credential.password_hash).where(Credential.user_id == p.id)) != "h:new":
                return "THE RESET WAS OVERWRITTEN"
    return "fine"


async def address_moves_under(action):
    """The address change is not finished when the other request comes: it must wait, then find nobody at the old address."""
    p = await Person().make()
    async with Session() as s:
        user = await TokenService(s, settings).lock_user(p.id, new_address=True)
        user.email = user.normalized_email = "new-" + p.email
        await s.flush()
        other = asyncio.create_task(action(p))
        await asyncio.sleep(0.3)
        waited = not other.done()
        await s.commit()
    await asyncio.gather(other, return_exceptions=True)
    async with Session() as s:
        links = await s.scalar(select(func.count()).select_from(ExternalIdentity).where(ExternalIdentity.user_id == p.id))
        password = await s.scalar(select(Credential.password_hash).where(Credential.user_id == p.id))
    return "fine" if waited and links == 1 and password == "h:old" else "THE OLD ADDRESS STILL COUNTED"


async def main(rounds: int) -> int:
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
        if await connection.scalar(select(func.count()).select_from(User)):
            sys.exit("This database already has people in it. Use an empty one.")
    pairs = [(a, b) for a in GIVES_TOKEN for b in (*ENDS_ALL, checkout, tester_code, sign_out)]
    pairs += [(a, b) for i, a in enumerate(ENDS_ALL) for b in (*ENDS_ALL[:i], checkout, tester_code)]
    pairs += [(new_address, b) for b in (*GIVES_TOKEN, *ENDS_ALL, checkout, tester_code, sign_out)]
    pairs += [(checkout, tester_code)]
    wrong = 0
    try:
        for first, second in pairs:
            seen = collections.Counter(await asyncio.gather(*[one_round(first, second, i) for i in range(rounds)]))
            wrong += rounds - seen["fine"]
            print(f"{first.__name__} twice with {second.__name__}: {dict(seen)}", flush=True)
        for action in (reset, social_new):
            answer = await address_moves_under(action)
            wrong += answer != "fine"
            print(f"{action.__name__} while the address moves: {answer}", flush=True)
    finally:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.drop_all)
        await engine.dispose()
    print("ALL FINE" if not wrong else f"{wrong} rounds went wrong")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(int(sys.argv[1]) if len(sys.argv) > 1 else 6)))
