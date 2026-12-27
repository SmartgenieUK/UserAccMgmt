"""Our own sign-in page: who may start, how an address is proved, and what the portal or the app gets back.

One request lives in Redis from the first page to the return address. It belongs to the first browser that opens it.
Everything handed out (request, Google state, return code) is random, short-lived and used once.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import uuid
from datetime import datetime
from urllib.parse import urlencode

from email_validator import EmailNotValidError, validate_email
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import AppError, AuthError
from app.models import Credential, ExternalIdentity, Membership, User
from app.models.enums import ExternalProvider
from app.security.jwt import create_account_token
from app.services.audit_service import AuditService
from app.services.email_service import EmailService
from app.services.identity_link_service import IdentityLinkService
from app.services.oauth_providers import GOOGLE_MAIL_DOMAINS, GoogleProvider
from app.services.oauth_service import MAX_VERIFY_ATTEMPTS
from app.services.rate_limit_service import count_hit, limit_emails
from app.services.token_service import TokenService
from app.utils.security import generate_pkce_pair, normalize_email
from app.utils.time import utcnow

logger = logging.getLogger("app.account")

REQUEST_SECONDS = 600
RETURN_CODE_SECONDS = 300
SCOPES = ("mcp.access", "offline_access")


class SignInError(AppError):
    """Shown on the page, in these words."""


class OAuthError(Exception):
    """An OAuth error code for the app: sent to its return address, or as the token endpoint's answer."""

    def __init__(self, error: str):
        self.error = error
        super().__init__(error)


RUN_OUT = "This sign-in has run out or was already used. Go back to Claude Code or the website and start again."
WRONG_CODE = "That code is wrong or has run out."
NOT_POSSIBLE = "We could not sign you in with that address. Please contact support."


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class AccountSignInService:
    def __init__(self, session: AsyncSession, settings: Settings, redis):
        self.session = session
        self.settings = settings
        self._redis = redis
        self.audit = AuditService(session, settings)
        self.tokens = TokenService(session, settings)
        if settings.ACCOUNT_GOOGLE_CLIENT_ID:  # this page's own client, so Google can show another name than elsewhere
            settings = settings.model_copy(update={
                "GOOGLE_CLIENT_ID": settings.ACCOUNT_GOOGLE_CLIENT_ID, "GOOGLE_CLIENT_SECRET": settings.ACCOUNT_GOOGLE_CLIENT_SECRET,
            })
        self.google = GoogleProvider(settings)

    @property
    def redis(self):
        """Everything here needs Redis except an app's refresh, which must go on working without it."""
        if not self._redis:
            raise AppError("Temporarily unavailable. Try again shortly.", status_code=503, code="temporarily_unavailable")
        return self._redis

    # --- short-lived records ---

    async def _put(self, kind: str, key: str, data: dict, seconds: int) -> None:
        await self.redis.setex(f"account:{kind}:{key}", seconds, json.dumps(data))

    async def _get(self, kind: str, key: str) -> dict | None:
        raw = await self.redis.get(f"account:{kind}:{key}")
        return json.loads(raw) if raw else None

    async def _take(self, kind: str, key: str) -> dict | None:
        """Read and remove. Of two callers together, only the one whose delete counts gets it."""
        data = await self._get(kind, key)
        return data if data and await self.redis.delete(f"account:{kind}:{key}") else None

    async def _keep(self, request_id: str, request: dict) -> None:
        """Save a changed request, only if it is still there: another tab may have just finished it, and that is final."""
        if not await self.redis.set(f"account:request:{request_id}", json.dumps(request), ex=REQUEST_SECONDS, xx=True):
            raise SignInError(RUN_OUT, code="request_invalid")

    # --- starting ---

    async def _start(self, request: dict) -> str:
        request_id = secrets.token_urlsafe(32)
        request["started"] = utcnow().isoformat()
        await self._put("request", request_id, request, REQUEST_SECONDS)
        return f"{self.settings.ACCOUNT_ISSUER}/signin?{urlencode({'request': request_id})}"

    async def start_from_portal(self) -> tuple[str, str]:
        if not self.settings.ACCOUNT_PORTAL_REDIRECT_URI:
            raise AuthError("Redirect URI not configured", code="oauth_redirect_missing")
        state = secrets.token_urlsafe(32)
        return await self._start({"return_to": self.settings.ACCOUNT_PORTAL_REDIRECT_URI, "state": state}), state

    async def start_from_app(self, params: dict[str, str]) -> str:
        """Where to send the browser next. A wrong app or return address is an error page, never a redirect."""
        client_id = params.get("client_id", "")
        return_to = self.settings.ACCOUNT_CLIENTS.get(client_id)
        if not return_to or params.get("redirect_uri") != return_to:
            raise SignInError("This sign-in link is not valid. Go back to the app and start again.", code="client_invalid")
        state = params.get("state", "")
        error = None
        if params.get("response_type") != "code":
            error = "unsupported_response_type"
        elif params.get("code_challenge_method") != "S256" or not re.fullmatch(r"[A-Za-z0-9_-]{43}", params.get("code_challenge", "")):
            error = "invalid_request"
        elif len(state) > 1024:
            error, state = "invalid_request", ""
        elif params.get("resource", self.settings.ACCOUNT_RESOURCE) != self.settings.ACCOUNT_RESOURCE:
            error = "invalid_target"
        elif not set(params.get("scope", "").split()) <= set(SCOPES):
            error = "invalid_scope"
        if error:
            return self._return_url(return_to, {"error": error}, state, client_id)
        return await self._start(
            {"return_to": return_to, "state": state, "client_id": client_id, "code_challenge": params["code_challenge"]}
        )

    def _return_url(self, return_to: str, result: dict, state: str, client_id: str | None) -> str:
        if state:
            result["state"] = state
        if client_id:
            result["iss"] = self.settings.ACCOUNT_ISSUER
        return f"{return_to}?{urlencode(result)}"

    # --- the page ---

    async def open(self, request_id: str, browser: str) -> dict:
        """The request, if it is this browser's. The first browser to open it owns it.

        One that sends no cookie never opened the page, so it can neither own a request nor go on with one.
        """
        if not browser:
            raise SignInError(RUN_OUT, code="request_invalid")
        request = await self._get("request", request_id)
        if not request:
            raise SignInError(RUN_OUT, code="request_invalid")
        if "browser" not in request:
            owner = f"account:owner:{request_id}"
            if await count_hit(self.redis, owner, REQUEST_SECONDS) > 1:  # another browser opened it at the same moment
                raise SignInError(RUN_OUT, code="request_invalid")
            request["browser"] = _hash(browser)
            await self._keep(request_id, request)
        if not hmac.compare_digest(request["browser"], _hash(browser)):
            raise SignInError(RUN_OUT, code="request_invalid")
        return request

    async def give_address(self, request_id: str, request: dict, typed: str) -> str | None:
        """Keep the address typed. Returns the Google address to go to, or None: this person needs a code."""
        try:
            email = validate_email(typed.strip(), check_deliverability=False).normalized
        except EmailNotValidError:
            raise SignInError("Please type a full email address.", code="email_invalid")
        request.update(email=email, google_failed=False, google=None)
        if normalize_email(email).rpartition("@")[2] in GOOGLE_MAIL_DOMAINS and self.google.client_id:
            await self._keep(request_id, request)
            state = secrets.token_urlsafe(32)
            verifier, challenge = generate_pkce_pair()
            await self._put("google", state, {"request": request_id, "verifier": verifier}, REQUEST_SECONDS)
            return await self.google.authorization_url(
                state=state, redirect_uri=self._google_return, code_challenge=challenge, login_hint=email
            )
        return None

    async def send_after_google_failed(self, request_id: str, request: dict) -> None:
        """Only to the address typed, and only once Google has not worked for it."""
        if not request.get("google_failed") or not self.settings.ACCOUNT_CODE_FALLBACK:
            raise SignInError(RUN_OUT, code="request_invalid")
        await self.send_code(request_id, request)

    async def send_code(self, request_id: str, request: dict) -> None:
        email = normalize_email(request["email"])
        await limit_emails(self.redis, self.settings, email)
        mailer = EmailService(self.settings)
        otp = mailer.generate_otp()
        await self._keep(request_id, request)
        await self._put("otp", request_id, {"otp": otp, "email": request["email"]}, REQUEST_SECONDS)
        await self.redis.delete(f"account:otp:{request_id}:tries")  # a new code gets its own tries
        try:
            await mailer.send_sign_in_code_email(request["email"], otp)
        except Exception as exc:  # noqa: BLE001 - whatever the email service raises, the person can only try again
            logger.error("sign-in code not sent: %s", type(exc).__name__)
            await self.redis.delete(f"account:otp:{request_id}")
            raise SignInError("We could not send the email. Please try again shortly.", status_code=503, code="email_failed")
        await self.audit.log_event(action="account_code_sent", metadata={"email_hash": _hash(email)})
        await self.session.commit()

    async def give_code(self, request_id: str, request: dict, typed: str) -> str:
        """The return address, with a return code, for the person whose mailbox this is."""
        pending = await self._get("otp", request_id)
        if not pending:
            raise SignInError(WRONG_CODE, code="otp_invalid")
        # Counted before comparing, so guesses sent together cannot get past the limit.
        tries = await count_hit(self.redis, f"account:otp:{request_id}:tries", REQUEST_SECONDS)
        right = hmac.compare_digest(typed.strip().encode(), pending["otp"].encode())
        if tries > MAX_VERIFY_ATTEMPTS or not right:
            if tries >= MAX_VERIFY_ATTEMPTS:
                await self.redis.delete(f"account:otp:{request_id}")
            await self.audit.log_event(
                action="account_code_failed", metadata={"email_hash": _hash(normalize_email(pending["email"])), "attempt": tries}
            )
            await self.session.commit()
            raise SignInError(WRONG_CODE, code="otp_invalid")
        if not await self._take("otp", request_id):
            raise SignInError(WRONG_CODE, code="otp_invalid")
        user = await self._person(lambda links: links.find_or_create_by_code(pending["email"]))
        return await self._finish(request_id, user, "email_code")

    async def back_from_google(self, state: str, code: str, browser: str) -> tuple[str, dict, str | None]:
        """(request id, request, return address). No return address: Google came back as someone else, and the page asks
        first (request["google"]); or Google did not work, and the page offers a code."""
        sent = await self._take("google", state)
        if not sent:
            raise SignInError(RUN_OUT, code="request_invalid")
        request_id = sent["request"]
        request = await self.open(request_id, browser)
        info = None
        try:
            if code:
                info = await self.google.fetch_user_info(
                    await self.google.exchange_code(code=code, redirect_uri=self._google_return, code_verifier=sent["verifier"])
                )
        except Exception as exc:  # noqa: BLE001 - any failure at Google's end leads to the same offer
            logger.warning("google sign-in failed: %s", type(exc).__name__)
        who = info and {"sub": info.sub, "email": info.email, "name": info.name, "email_verified": info.email_verified}
        # A known Google person signs in whatever their address is now. Anyone else needs an address Google vouches for.
        if not who or not (who["email"] and who["email_verified"] or await self._known_to_google(who["sub"])):
            request.update(google_failed=True, google=None)
            await self._keep(request_id, request)
            return request_id, request, None
        if normalize_email(info.email or "") != normalize_email(request["email"]):
            request.update(google_failed=False, google={**who, "shown": _hash(who["sub"])})
            await self._keep(request_id, request)
            return request_id, request, None
        return request_id, request, await self._finish_from_google(request_id, who)

    async def go_on_as_google_says(self, request_id: str, request: dict, shown: str) -> str:
        """They typed one address, Google came back with another, and they have now said that is fine. `shown` tells
        which one the page named: another tab may have come back with yet another since."""
        if not request.get("google") or not hmac.compare_digest(shown.encode(), request["google"]["shown"].encode()):
            raise SignInError(RUN_OUT, code="request_invalid")
        return await self._finish_from_google(request_id, request["google"])

    async def _finish_from_google(self, request_id: str, who: dict) -> str:
        if who["email"] and who["email_verified"]:
            user = await self._person(
                lambda links: links.find_or_create_user(ExternalProvider.GOOGLE, who["sub"], who["email"], who["name"], True)
            )
        else:  # only someone whose Google id we still know: their link may have gone while the page waited
            user = await IdentityLinkService(self.session).find_linked_user(ExternalProvider.GOOGLE, who["sub"])
            if user is None:
                raise SignInError(RUN_OUT, code="request_invalid")
        return await self._finish(request_id, user, "google")

    @property
    def _google_return(self) -> str:
        return f"{self.settings.ACCOUNT_ISSUER}/signin/google/return"

    async def _known_to_google(self, sub: str) -> bool:
        return (
            await self.session.execute(
                select(ExternalIdentity.id).where(
                    ExternalIdentity.provider == ExternalProvider.GOOGLE, ExternalIdentity.provider_user_id == sub
                )
            )
        ).first() is not None

    async def _person(self, find) -> User:
        links = IdentityLinkService(self.session)
        try:
            return await find(links)
        except IntegrityError:  # the same person's other sign-in made the account a moment ago, so now it is found
            await self.session.rollback()
            return await find(links)

    # --- returning ---

    async def _finish(self, request_id: str, user: User, via: str) -> str:
        if await self._membership(user) is None:  # nothing is committed, so a new link is dropped too
            raise SignInError(NOT_POSSIBLE, code="sign_in_refused")
        request = await self._take("request", request_id)
        if not request:
            raise SignInError(RUN_OUT, code="request_invalid")
        await self.audit.log_event(
            action="account_sign_in", user_id=str(user.id), metadata={"via": via, "client_id": request.get("client_id")}
        )
        await self.session.commit()
        code = secrets.token_urlsafe(32)
        await self._put("return", code, {**request, "user_id": str(user.id)}, RETURN_CODE_SECONDS)
        return self._return_url(request["return_to"], {"code": code}, request["state"], request.get("client_id"))

    async def _membership(self, user: User | None) -> Membership | None:
        """None for a disabled person, or one whose workspaces are all switched off."""
        if user is None or not user.is_active:
            return None
        return await IdentityLinkService(self.session).primary_membership(user)

    async def finish_for_portal(self, code: str, state: str) -> tuple[str, str, int]:
        sent = await self._take("return", code)
        if not sent or sent.get("client_id") or not hmac.compare_digest(sent["state"].encode(), state.encode()):
            raise AuthError("Invalid or expired sign-in", code="oauth_state_invalid")
        user = await self._signed_in_person(sent)
        membership = await self._membership(user)
        if membership is None:
            raise AuthError("Invalid or expired sign-in", code="oauth_state_invalid")
        pair = await self.tokens.create_pair(user, membership)
        await self.session.commit()
        return pair

    async def token(self, form: dict[str, str]) -> dict:
        """The token endpoint, for an app that holds no secret."""
        grant, client_id = form.get("grant_type"), form.get("client_id", "")
        if not grant:
            raise OAuthError("invalid_request")
        if grant not in ("authorization_code", "refresh_token"):
            raise OAuthError("unsupported_grant_type")
        if client_id not in self.settings.ACCOUNT_CLIENTS:
            raise OAuthError("invalid_client")
        if form.get("resource", self.settings.ACCOUNT_RESOURCE) != self.settings.ACCOUNT_RESOURCE:
            raise OAuthError("invalid_target")
        if grant == "refresh_token":
            user, refresh = await self._refresh(form.get("refresh_token", ""), client_id)
        else:
            user = await self._use_code(form, client_id)
            refresh = await self.tokens.create_app_refresh_token(user.id, client_id)
        if await self._membership(user) is None:
            raise OAuthError("invalid_grant")
        access, expires_in = create_account_token(self.settings, str(user.id), client_id)
        await self.session.commit()
        return {
            "access_token": access, "token_type": "Bearer", "expires_in": expires_in, "refresh_token": refresh,
            "scope": " ".join(SCOPES),
        }

    async def _refresh(self, token: str, client_id: str) -> tuple[User, str]:
        try:
            return await self.tokens.rotate_app_refresh_token(token, client_id)
        except AuthError:
            raise OAuthError("invalid_grant")

    async def _use_code(self, form: dict[str, str], client_id: str) -> User:
        code, verifier = form.get("code"), form.get("code_verifier")
        if not code or not verifier or not form.get("redirect_uri"):
            raise OAuthError("invalid_request")
        sent = await self._take("return", code)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        if (
            not sent
            or sent.get("client_id") != client_id
            or sent["return_to"] != form["redirect_uri"]
            or not hmac.compare_digest(sent["code_challenge"], challenge)
        ):
            raise OAuthError("invalid_grant")
        user = await self._signed_in_person(sent)
        if user is None:
            raise OAuthError("invalid_grant")
        return user

    async def _signed_in_person(self, sent: dict) -> User | None:
        """Whose return code this is; None if their password was set or changed since the sign-in started, which ends
        every sign-in. Their row stays locked until we commit, so a reset at the same moment comes wholly before or after."""
        user = await self.tokens.lock_user(uuid.UUID(sent["user_id"]))
        changed = user and await self.session.scalar(select(Credential.password_changed_at).where(Credential.user_id == user.id))
        return None if changed and changed >= datetime.fromisoformat(sent["started"]) else user
