"""Run this service on your own machine with a pretend Google and a pretend mailbox, for tests against the sign-in page.

    python scripts/local_sign_in.py        (needs requirements.txt and requirements-dev.txt)

Real settings still apply if you set them first, such as ACCOUNT_RESOURCE, ACCOUNT_CLIENTS (JSON),
ACCOUNT_PORTAL_REDIRECT_URI, DEVGENIE_SERVICE_SECRET and PORT. It listens on this machine only, uses a new empty
database each time, and removes it when stopped. The container image does not include this file.

    EXISTING_PERSON="ada@gmail.com,<entra object id>"    starts with this person already there: linked to Entra, on a
    manual Pro plan. Their account id is printed.

    GET /pretend-mailbox?email=...    the last code sent to that address
    Pretend Google signs in whoever was typed. fail...@gmail.com: Google refuses. other...@gmail.com: Google answers
    with an address it does not run, so the page asks for a code.
"""
import json
import os
import sys
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
PORT = int(os.environ.get("PORT", "8099"))
HERE = f"http://localhost:{PORT}"


def main() -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    with tempfile.TemporaryDirectory() as folder:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        for name, value in {
            "SECRET_KEY": "local-only-secret-key-of-32-characters",
            "JWT_ALGORITHM": "RS256", "JWT_PRIVATE_KEY_PEM": key.decode(), "JWT_KID": "local", "JWT_ISSUER": f"{HERE}/older",
            "ACCOUNT_ISSUER": HERE, "ACCOUNT_RESOURCE": "http://localhost:8000/mcp",
            "ACCOUNT_CLIENTS": json.dumps({"devgenie-claude-code": "http://localhost:33418/callback"}),
            "ACCOUNT_PORTAL_REDIRECT_URI": "http://localhost:8000/portal/return",
            "ACCOUNT_PRODUCT_NAME": "Local Product", "ACCOUNT_TERMS_URL": "https://example.com/terms",
            "ACCOUNT_SUPPORT_EMAIL": "support@example.com",
            "RATE_LIMIT_EMAILS_PER_MINUTE": "1000", "RATE_LIMIT_EMAILS_PER_HOUR": "1000",
            "DEVGENIE_SERVICE_SECRET": "local-only-service-secret-0123456789",
        }.items():
            os.environ.setdefault(name, value)
        # Never anyone's real database, Redis, Google client or mail server, whatever the shell or a .env file says.
        os.environ.update(
            DATABASE_URL=f"sqlite+aiosqlite:///{folder}/local.db", REDIS_URL="", REDIS_REQUIRED="false",
            GOOGLE_CLIENT_ID="pretend", GOOGLE_CLIENT_SECRET="pretend",
            ACCOUNT_GOOGLE_CLIENT_ID="", ACCOUNT_GOOGLE_CLIENT_SECRET="",
        )
        serve()


def serve() -> None:
    import uvicorn
    from fastapi import FastAPI, Form, Header, Request
    from fastapi.responses import RedirectResponse
    from sqlalchemy import select

    from app.db.base import Base
    from app.db.session import AsyncSessionLocal, engine
    from app.main import app
    from app.models import Plan, Subscription
    from app.models.enums import ExternalProvider
    from app.models.plan import DEFAULT_PLANS
    from app.services.email_service import EmailService
    from app.services.identity_link_service import IdentityLinkService
    from app.services.oauth_providers import GoogleProvider
    from tests.conftest import FakeRedis

    mailbox: dict[str, str] = {}

    async def add_existing(session, email: str, entra_id: str) -> None:
        user = await IdentityLinkService(session).find_or_create_user(ExternalProvider.ENTRA_EXTERNAL, entra_id, email)
        membership = await IdentityLinkService(session).primary_membership(user)
        plan = await session.scalar(select(Plan).where(Plan.product == "devgenie", Plan.code == "pro"))
        session.add(Subscription(org_id=membership.org_id, product="devgenie", plan_id=plan.id, status="active", source="manual"))
        await session.commit()
        print(f"Existing person: {email}, account id {user.id}", flush=True)

    async def send(self, to: str, code: str) -> None:
        mailbox[to.lower()] = code

    EmailService.send_sign_in_code_email = EmailService.send_verification_email = send
    GoogleProvider.authorization_endpoint = f"{HERE}/pretend-google/authorize"
    GoogleProvider.token_endpoint = f"{HERE}/pretend-google/token"
    GoogleProvider.userinfo_endpoint = f"{HERE}/pretend-google/userinfo"

    @asynccontextmanager
    async def start(_):
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        async with AsyncSessionLocal() as session:
            session.add_all([Plan(**plan) for plan in DEFAULT_PLANS])
            await session.commit()
            if os.environ.get("EXISTING_PERSON"):
                await add_existing(session, *os.environ["EXISTING_PERSON"].split(","))
        app.state.redis = FakeRedis()
        yield
        await engine.dispose()

    local = FastAPI(lifespan=start)

    @local.get("/pretend-mailbox")
    async def read(email: str):
        return {"code": mailbox.get(email.lower())}

    @local.get("/pretend-google/authorize")
    async def authorize(request: Request):
        query = request.query_params
        who = query.get("login_hint", "someone@gmail.com")
        answer = {"error": "access_denied"} if who.startswith("fail") else {"code": who}
        return RedirectResponse(f"{query['redirect_uri']}?{urlencode({**answer, 'state': query['state']})}", 303)

    @local.post("/pretend-google/token")
    async def token(code: str = Form()):
        return {"access_token": code, "token_type": "Bearer", "expires_in": 3600}

    @local.get("/pretend-google/userinfo")
    async def userinfo(authorization: str = Header()):
        who = authorization.removeprefix("Bearer ")
        if who.startswith("switch"):  # Google comes back as another account than the one typed
            who = "picked@gmail.com"
        email = who.partition("@")[0] + "@elsewhere.example" if who.startswith("other") else who
        return {"sub": f"pretend-{who}", "email": email, "email_verified": True, "name": "Local Person"}

    local.mount("/", app)
    print(f"Sign-in page service on {HERE}, for this machine only. Ctrl+C stops it.")
    uvicorn.run(local, host="127.0.0.1", port=PORT, log_level="warning")


if __name__ == "__main__":
    main()
