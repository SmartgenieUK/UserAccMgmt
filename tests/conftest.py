from __future__ import annotations

import os
import sys
import types
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker

try:
    import aiosmtplib  # type: ignore
except ModuleNotFoundError:
    aiosmtplib = types.ModuleType("aiosmtplib")

    async def _fake_send(*args, **kwargs):
        return {}

    aiosmtplib.send = _fake_send  # type: ignore[attr-defined]
    sys.modules["aiosmtplib"] = aiosmtplib

os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./test.db"
os.environ["REDIS_REQUIRED"] = "false"
os.environ["SMTP_HOST"] = "localhost"
os.environ["SMTP_PORT"] = "25"
os.environ["SMTP_USER"] = "test"
os.environ["SMTP_PASSWORD"] = "test"
os.environ["EMAIL_FROM"] = "noreply@example.com"
os.environ["SECRET_KEY"] = "test_secret_key_32_chars_minimum"
os.environ["PUBLIC_BASE_URL"] = "http://localhost"

from app.core.config import get_settings
from app.db.base import Base
from app.db.session import get_session
from app.main import app
from app.models.plan import Plan, DEFAULT_PLANS
from app.services.email_service import EmailService
from app.services.rate_limit_service import InMemoryRateLimiter

get_settings.cache_clear()


class FakeRedis:
    """The subset of redis.asyncio the app uses: OTP storage and rate-limit counters."""

    def __init__(self):
        self.store: dict[str, str] = {}

    async def setex(self, key, ttl, value):
        self.store[key] = value

    async def set(self, key, value, ex, xx):
        assert ex > 0 and xx
        if key not in self.store:
            return None
        self.store[key] = value
        return True

    async def get(self, key):
        return self.store.get(key)

    async def delete(self, key):
        return 1 if self.store.pop(key, None) is not None else 0

    async def incr(self, key):
        self.store[key] = str(int(self.store.get(key, "0")) + 1)
        return int(self.store[key])

    async def expire(self, key, ttl):
        return True

    def pipeline(self):
        return FakePipeline(self)


class FakePipeline:
    """SET NX then INCR, applied together, as in rate_limit_service.count_hit."""

    def __init__(self, redis):
        self.redis = redis

    def set(self, key, value, ex, nx):
        assert ex > 0 and nx
        self.key, self.value = key, value

    def incr(self, key):
        assert key == self.key

    async def execute(self):
        self.redis.store.setdefault(self.key, str(self.value))
        return [None, await self.redis.incr(self.key)]


@pytest.fixture(autouse=True)
def redis_was_up(monkeypatch):
    """Each test starts, and leaves the next one, with no outage remembered."""
    monkeypatch.setattr("app.middleware.rate_limit._skip_redis_until", 0.0)
    monkeypatch.setattr("app.middleware.rate_limit._while_redis_is_down", InMemoryRateLimiter())


@pytest.fixture()
async def engine():
    engine = create_async_engine(os.environ["DATABASE_URL"], future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest.fixture()
async def db_session(engine):
    async_session = async_sessionmaker(engine, expire_on_commit=False)
    async with async_session() as session:
        session.add_all(Plan(**plan) for plan in DEFAULT_PLANS)  # same seed as the migration
        await session.commit()
        yield session


@pytest.fixture()
def fake_redis():
    return FakeRedis()


@pytest.fixture()
async def client(db_session, fake_redis):
    async def override_get_session():
        yield db_session

    app.dependency_overrides[get_session] = override_get_session
    app.state.redis = fake_redis
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()
    app.state.redis = None


@pytest.fixture()
def sent_otps(monkeypatch):
    """Capture the OTP the app would have emailed, instead of sending it."""
    captured: list[str] = []

    async def _capture(self, to_email, otp):
        captured.append(otp)

    monkeypatch.setattr(EmailService, "send_verification_email", _capture)
    return captured


@pytest.fixture(autouse=True)
def mock_email_delivery(monkeypatch):
    async def _fake_send(*args, **kwargs):
        return {}

    monkeypatch.setattr(aiosmtplib, "send", _fake_send, raising=False)


@pytest.fixture(scope="session")
def rsa_keypair() -> tuple[bytes, bytes]:
    """A throwaway RS256 keypair, generated per test session and never written to disk.

    Tests that mint or verify asymmetric tokens use this instead of the shared SECRET_KEY,
    so the test base cannot forge production-shaped tokens.
    """
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


@pytest.fixture()
async def session_factory(engine):
    """A session factory over the test DB, with the plan seed committed (for fresh_client)."""
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        session.add_all(Plan(**plan) for plan in DEFAULT_PLANS)
        await session.commit()
    return factory


@pytest.fixture()
async def fresh_client(session_factory, fake_redis):
    """Production's session model: a NEW session per request, closed without committing (like get_session).

    What a route does not commit is lost, so a test that reads back through `session_factory` afterwards
    proves the write is durable. The shared `client`/`db_session` fixtures cannot show that.
    """

    async def per_request_session():
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_session] = per_request_session
    app.state.redis = fake_redis
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()
    app.state.redis = None
