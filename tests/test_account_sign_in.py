"""Our own sign-in page: one address box for the portal and for apps that hold no secret (Claude Code).

An existing person must land on the same account whichever way they come in, so those tests are first.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import re
from datetime import timedelta
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from httpx import ASGITransport, AsyncClient
from redis.asyncio import Redis
from sqlalchemy import delete, select, update

from app.core.config import Settings, get_settings
from app.db.session import get_session
from app.main import app
from app.models import AuditEvent, Credential, ExternalIdentity, Invitation, Membership, Organization, Plan, RefreshToken, Subscription, User
from app.models.enums import ExternalProvider, Role
from app.security.hashing import hash_password
from app.security.keys import get_keyring
from app.services import oauth_providers
from app.services.email_service import EmailService
from app.utils.time import utcnow

ISSUER = "https://account.example.com"
RESOURCE = "https://product.example.com/mcp"
CLIENT = "example-cli"
CALLBACK = "http://localhost:33418/callback"
PORTAL = "https://product.example.com/portal/return"
SECRET = "svc-secret-0123456789-abcdefghij-XYZ"
VERIFIER = "v" * 50
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()
LOOKUP = "/api/v1/internal/entitlements/by-subject"


def _settings(pem, **more):
    return get_settings().model_copy(update={
        "JWT_ALGORITHM": "RS256", "JWT_PRIVATE_KEY_PEM": pem.decode(), "JWT_KID": "k1",
        "DEVGENIE_SERVICE_SECRET": SECRET, "ACCOUNT_ISSUER": ISSUER, "ACCOUNT_RESOURCE": RESOURCE,
        "ACCOUNT_CLIENTS": {CLIENT: CALLBACK}, "ACCOUNT_PORTAL_REDIRECT_URI": PORTAL,
        "ACCOUNT_PRODUCT_NAME": "Example <App>", "ACCOUNT_TERMS_URL": "https://example.com/terms", "ACCOUNT_SUPPORT_EMAIL": "help@example.com",
        "GOOGLE_CLIENT_ID": "g-id", "GOOGLE_CLIENT_SECRET": "g-secret", **more,
    })


@pytest.fixture()
def settings(rsa_keypair):
    return _settings(rsa_keypair[0])


@pytest.fixture()
def codes(monkeypatch):
    sent = []

    async def send(self, to, otp):
        sent.append((to, otp))

    monkeypatch.setattr(EmailService, "send_sign_in_code_email", send)
    return sent


@pytest.fixture()
def google(monkeypatch):
    """What Google's userinfo answers; "fail" makes the exchange fail."""
    answer = {}

    class Resp:
        def raise_for_status(self):
            return None

        def json(self):
            return dict(answer)

    class Client:
        def __init__(self, *args, **kwargs):
            self.kwargs = kwargs

        def create_authorization_url(self, url, **params):
            from urllib.parse import urlencode
            return f"{url}?{urlencode({**params, 'redirect_uri': self.kwargs['redirect_uri']})}", None

        async def fetch_token(self, *args, **kwargs):
            if answer.get("fail"):
                raise RuntimeError("google is down")
            return {"access_token": "at"}

        async def get(self, url):
            return Resp()

        async def aclose(self):
            return None

    monkeypatch.setattr(oauth_providers, "AsyncOAuth2Client", Client)
    return answer


@pytest.fixture()
async def browser(session_factory, fake_redis, settings, codes, google):
    async def per_request_session():
        async with session_factory() as s:
            yield s

    app.dependency_overrides[get_session] = per_request_session
    app.dependency_overrides[get_settings] = lambda: settings
    app.state.redis = fake_redis
    async with AsyncClient(transport=ASGITransport(app=app), base_url=ISSUER) as c:
        yield c
    app.dependency_overrides.clear()
    app.state.redis = None


def other_browser():
    return AsyncClient(transport=ASGITransport(app=app), base_url=ISSUER)


async def _person(factory, email, *, entra=None, google=None, password=False, pro=False, verified=True, active=True):
    async with factory() as s:
        user = User(email=email, normalized_email=email.lower(), is_verified=verified, is_active=active)
        org = Organization(name=f"{email} org", slug=email.replace("@", "-").replace(".", "-"))
        s.add_all([user, org])
        await s.flush()
        s.add(Membership(user_id=user.id, org_id=org.id, role=Role.ADMIN))
        for provider, sub in ((ExternalProvider.ENTRA_EXTERNAL, entra), (ExternalProvider.GOOGLE, google)):
            if sub:
                s.add(ExternalIdentity(user_id=user.id, provider=provider, provider_user_id=sub, email=email))
        if password:
            s.add(Credential(user_id=user.id, password_hash=hash_password("CorrectPass1!")))
        if pro:
            plan = (await s.execute(select(Plan).where(Plan.product == "devgenie", Plan.code == "pro"))).scalar_one()
            s.add(Subscription(org_id=org.id, product="devgenie", plan_id=plan.id, status="active", source="manual"))
        await s.commit()
        return str(user.id), str(org.id)


def _authorize(**changes):
    params = {"response_type": "code", "client_id": CLIENT, "code_challenge": CHALLENGE, "code_challenge_method": "S256",
              "redirect_uri": CALLBACK, "state": "client-state", "scope": "mcp.access offline_access", "resource": RESOURCE}
    return {k: v for k, v in {**params, **changes}.items() if v is not None}


async def _open_from_app(c, **changes):
    r = await c.get("/oauth/authorize", params=_authorize(**changes))
    assert r.status_code == 303, r.text
    return r.headers["location"]


async def _open_from_portal(c):
    r = await c.get("/api/v1/oauth/account/authorize")
    assert r.status_code == 200, r.text
    assert set(r.json()) == {"authorization_url", "state"}
    assert r.json()["authorization_url"].startswith(ISSUER + "/")
    return r.json()["authorization_url"], r.json()["state"]


def _request_id(url):
    return parse_qs(urlparse(url).query)["request"][0]


async def _type_address(c, url, email):
    page = await c.get(url)
    assert page.status_code == 200, page.text
    return await c.post("/signin", data={"request": _request_id(url), "email": email})


async def _by_code(c, url, email, codes):
    r = await _type_address(c, url, email)
    assert r.status_code == 200, r.text
    return await c.post("/signin/code", data={"request": _request_id(url), "code": codes[-1][1]})


async def _by_google(c, url, email):
    r = await _type_address(c, url, email)
    assert r.status_code == 303, r.text
    to = urlparse(r.headers["location"])
    assert to.netloc == "accounts.google.com"
    q = parse_qs(to.query)
    assert q["login_hint"] == [email] and q["redirect_uri"] == [f"{ISSUER}/signin/google/return"]
    return await c.get("/signin/google/return", params={"code": "g-code", "state": q["state"][0]})


async def _go_on(c, url, r, name):
    """Google came back as someone other than the address typed: the page names them, and nothing happens until they agree."""
    assert r.status_code == 200 and f"Continue as {name}" in r.text and "Use another address" in r.text
    return await c.post("/signin/google/continue", data=_agreed(url, r))


def _agreed(url, page):
    return {"request": _request_id(url), "shown": re.search(r'name="shown" value="(\w+)"', page.text)[1]}


def _returned(r, to=CALLBACK):
    assert r.status_code == 303, r.text
    assert r.headers["location"].startswith(to + "?")
    return {k: v[0] for k, v in parse_qs(urlparse(r.headers["location"]).query).items()}


async def _token(c, **form):
    return await c.post("/oauth/token", data=form)


async def _exchange(c, code, **changes):
    form = {"grant_type": "authorization_code", "code": code, "code_verifier": VERIFIER, "redirect_uri": CALLBACK,
            "client_id": CLIENT, "resource": RESOURCE, **changes}
    return await _token(c, **{k: v for k, v in form.items() if v is not None})


async def _refresh(c, token, **changes):
    return await _token(c, **{"grant_type": "refresh_token", "refresh_token": token, "client_id": CLIENT, "resource": RESOURCE, **changes})


async def _signed_in(c, codes, email="ada@example.org"):
    back = _returned(await _by_code(c, await _open_from_app(c), email, codes))
    r = await _exchange(c, back["code"])
    assert r.status_code == 200, r.text
    return r.json()


def _claims(settings, token):
    return jwt.decode(token, get_keyring(settings).public_key("k1"), algorithms=["RS256"], audience=RESOURCE, issuer=ISSUER)


async def _paid_for(c, sub, provider="uam"):
    return await c.get(LOOKUP, params={"provider": provider, "oid": sub, "product": "devgenie"}, headers={"X-Service-Secret": SECRET})


async def _count(factory, model):
    async with factory() as s:
        return len((await s.execute(select(model))).scalars().all())


# --- the same person, the same account ----------------------------------------------------------------------


@pytest.mark.parametrize("email, before", [
    ("ada@gmail.com", {"entra": "11111111-0000-4000-8000-000000000001"}),
    ("a.da@gmail.com", {"google": "g-ada"}),
    ("ada@example.org", {"entra": "11111111-0000-4000-8000-000000000002"}),
    ("ada@example.org", {"password": True}),
])
@pytest.mark.parametrize("way", ["code", "google"])
@pytest.mark.parametrize("start", ["app", "portal"])
async def test_an_existing_person_keeps_their_account_and_plan(browser, session_factory, settings, codes, google, email, before, way, start):
    user_id, org_id = await _person(session_factory, email, pro=True, **before)
    if way == "code":
        google["fail"] = True  # a Gmail address is offered a code only when Google does not work
    google.update({"sub": "g-ada", "email": email, "email_verified": True})
    url, state = (await _open_from_app(browser), "client-state") if start == "app" else await _open_from_portal(browser)
    if email.endswith("@gmail.com"):
        r = await _by_google(browser, url, email)
        if way == "code":
            assert r.status_code == 200 and "code" in r.text
            await browser.post("/signin/send", data={"request": _request_id(url)})
            r = await browser.post("/signin/code", data={"request": _request_id(url), "code": codes[-1][1]})
    else:
        r = await _by_code(browser, url, email, codes)
    back = _returned(r, CALLBACK if start == "app" else PORTAL)
    assert back["state"] == state
    if start == "app":
        token = (await _exchange(browser, back["code"])).json()["access_token"]
        assert _claims(settings, token)["sub"] == user_id
    else:
        r = await browser.post("/api/v1/oauth/account/callback", json={"code": back["code"], "state": state})
        me = await browser.get("/api/v1/me", headers={"Authorization": f"Bearer {r.json()['access_token']}"})
        assert me.json()["id"] == user_id
    paid = (await _paid_for(browser, user_id)).json()
    assert (paid["account_id"], paid["org_id"], paid["tier"]) == (user_id, org_id, "pro")
    assert await _count(session_factory, User) == 1 and await _count(session_factory, Organization) == 1


async def test_a_new_person_gets_one_free_account(browser, session_factory, settings, codes):
    first = await _signed_in(browser, codes)
    second = await _signed_in(browser, codes, "ADA@example.org ")
    sub = _claims(settings, first["access_token"])["sub"]
    assert _claims(settings, second["access_token"])["sub"] == sub
    paid = (await _paid_for(browser, sub)).json()
    assert (paid["tier"], paid["account_id"]) == ("lite", sub)
    assert await _count(session_factory, User) == 1


async def test_a_dot_in_a_gmail_address_never_joins_another_account(browser, session_factory, google):
    await _person(session_factory, "a.da@gmail.com")
    google.update({"sub": "g-other", "email": "ada@gmail.com", "email_verified": True})
    _returned(await _by_google(browser, await _open_from_app(browser), "ada@gmail.com"))
    assert await _count(session_factory, User) == 2


async def test_a_password_set_before_the_address_was_proved_is_dropped(browser, session_factory, codes):
    user_id, _ = await _person(session_factory, "ada@example.org", password=True, verified=False)
    await _signed_in(browser, codes)
    async with session_factory() as s:
        assert (await s.get(User, user_id)).is_verified
    assert await _count(session_factory, Credential) == 0


# --- the lookup and the portal's two routes ------------------------------------------------------------------


async def test_the_lookup_by_our_own_id(browser, session_factory):
    user_id, _ = await _person(session_factory, "ada@example.org", entra="11111111-0000-4000-8000-000000000001", pro=True)
    ours = await _paid_for(browser, user_id)
    assert ours.status_code == 200
    assert ours.json() == (await _paid_for(browser, "11111111-0000-4000-8000-000000000001", "entra")).json()


@pytest.mark.parametrize("oid", ["not-an-id", "", "11111111-0000-4000-8000-00000000ffff", "'; drop table users"])
async def test_the_lookup_of_an_unknown_id(browser, oid):
    assert (await _paid_for(browser, oid)).status_code == 404


async def test_the_lookup_of_a_disabled_person(browser, session_factory):
    user_id, _ = await _person(session_factory, "ada@example.org", active=False)
    assert (await _paid_for(browser, user_id)).status_code == 404


async def test_the_portal_code_works_once_and_only_with_its_state(browser, codes):
    url, state = await _open_from_portal(browser)
    back = _returned(await _by_code(browser, url, "ada@example.org", codes), PORTAL)
    assert "iss" not in back
    send = lambda **body: browser.post("/api/v1/oauth/account/callback", json=body)  # noqa: E731
    assert (await send(code="made-up", state=state)).status_code == 401
    r = await send(code=back["code"], state=state)
    assert r.status_code == 200 and {"access_token", "refresh_token", "expires_in"} <= set(r.json())
    assert (await browser.post("/api/v1/refresh", json={"refresh_token": r.json()["refresh_token"]})).status_code == 200
    assert (await send(code=back["code"], state=state)).status_code == 401
    url, _ = await _open_from_portal(browser)
    back = _returned(await _by_code(browser, url, "ada@example.org", codes), PORTAL)
    assert (await send(code=back["code"], state="another")).status_code == 401


async def test_the_portal_and_the_app_cannot_use_each_others_codes(browser, codes):
    url, state = await _open_from_portal(browser)
    back = _returned(await _by_code(browser, url, "ada@example.org", codes), PORTAL)
    assert (await _exchange(browser, back["code"], redirect_uri=PORTAL)).json() == {"error": "invalid_grant"}
    back = _returned(await _by_code(browser, await _open_from_app(browser), "ada@example.org", codes))
    r = await browser.post("/api/v1/oauth/account/callback", json={"code": back["code"], "state": "client-state"})
    assert r.status_code == 401


async def test_switched_off_everything_is_as_before(browser, settings):
    app.dependency_overrides[get_settings] = lambda: settings.model_copy(update={"ACCOUNT_ISSUER": None})
    assert (await browser.get("/api/v1/oauth/account/authorize")).status_code == 422
    assert (await browser.post("/api/v1/oauth/account/callback", json={"code": "c", "state": "s"})).status_code == 422
    for path in ("/.well-known/oauth-authorization-server", "/oauth/authorize", "/signin?request=x"):
        assert (await browser.get(path)).status_code == 404
    assert (await _token(browser, grant_type="refresh_token")).status_code == 404


# --- signing in from the app ---------------------------------------------------------------------------------


async def test_the_description_file(browser):
    r = await browser.get("/.well-known/oauth-authorization-server")
    assert r.json() == {
        "issuer": ISSUER, "authorization_endpoint": f"{ISSUER}/oauth/authorize", "token_endpoint": f"{ISSUER}/oauth/token",
        "jwks_uri": f"{ISSUER}/.well-known/jwks.json", "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"], "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"], "scopes_supported": ["mcp.access", "offline_access"],
        "authorization_response_iss_parameter_supported": True,
    }


async def test_the_app_gets_a_token_that_says_who_and_nothing_else(browser, settings, codes):
    back = _returned(await _by_code(browser, await _open_from_app(browser, prompt="consent"), "ada@example.org", codes))
    assert (back["state"], back["iss"], set(back)) == ("client-state", ISSUER, {"code", "state", "iss"})
    r = await _exchange(browser, back["code"])
    assert r.headers["cache-control"] == "no-store"
    body = r.json()
    assert set(body) == {"access_token", "token_type", "expires_in", "refresh_token", "scope"}
    assert (body["token_type"], body["expires_in"]) == ("Bearer", 3600)
    head = jwt.get_unverified_header(body["access_token"])
    assert (head["alg"], head["kid"], head["typ"]) == ("RS256", "k1", "at+jwt")
    claims = _claims(settings, body["access_token"])
    assert set(claims) == {"iss", "aud", "sub", "client_id", "scp", "iat", "exp", "jti"}
    assert (claims["aud"], claims["client_id"], claims["scp"], claims["exp"] - claims["iat"]) == (RESOURCE, CLIENT, "mcp.access", 3600)


@pytest.mark.parametrize("changes", [
    {"client_id": "someone-else"}, {"client_id": None}, {"redirect_uri": None},
    {"redirect_uri": "http://localhost:33418/callback/"}, {"redirect_uri": "http://localhost:9999/callback"},
    {"redirect_uri": "https://evil.example/callback"}, {"redirect_uri": CALLBACK + "?x=1"},
])
async def test_a_wrong_app_or_return_address_never_redirects(browser, changes):
    r = await browser.get("/oauth/authorize", params=_authorize(**changes))
    assert r.status_code == 400 and "location" not in r.headers


@pytest.mark.parametrize("changes, error", [
    ({"response_type": "token"}, "unsupported_response_type"), ({"code_challenge": None}, "invalid_request"),
    ({"code_challenge": "short"}, "invalid_request"), ({"code_challenge_method": "plain"}, "invalid_request"),
    ({"code_challenge_method": None}, "invalid_request"), ({"resource": "https://other.example"}, "invalid_target"),
    ({"scope": "admin"}, "invalid_scope"),
])
async def test_other_mistakes_go_back_to_the_app(browser, changes, error):
    back = _returned(await browser.get("/oauth/authorize", params=_authorize(**changes)))
    assert back == {"error": error, "state": "client-state", "iss": ISSUER}


@pytest.mark.parametrize("changes", [
    {"code_verifier": "w" * 50}, {"code_verifier": None}, {"redirect_uri": "http://localhost:1/callback"},
    {"redirect_uri": None}, {"client_id": "someone-else"}, {"resource": "https://other.example"},
])
async def test_a_stolen_code_is_no_use_and_is_spent(browser, codes, changes):
    back = _returned(await _by_code(browser, await _open_from_app(browser), "ada@example.org", codes))
    r = await _exchange(browser, back["code"], **changes)
    assert r.status_code == 400 and r.json()["error"] in ("invalid_grant", "invalid_request", "invalid_target", "invalid_client")
    if "client_id" not in changes and None not in changes.values() and "resource" not in changes:
        assert (await _exchange(browser, back["code"])).json() == {"error": "invalid_grant"}


async def test_a_code_works_once_even_for_two_requests_together(browser, codes):
    back = _returned(await _by_code(browser, await _open_from_app(browser), "ada@example.org", codes))
    got = await asyncio.gather(_exchange(browser, back["code"]), _exchange(browser, back["code"]))
    assert sorted(r.status_code for r in got) == [200, 400]


async def test_unknown_grants_are_refused(browser):
    assert (await _token(browser, grant_type="password", client_id=CLIENT)).json() == {"error": "unsupported_grant_type"}
    assert (await _token(browser, client_id=CLIENT)).json() == {"error": "invalid_request"}


async def test_neither_side_takes_the_others_tokens(browser, codes):
    ours = await _signed_in(browser, codes)
    for path in ("/api/v1/me", "/api/v1/orgs", "/api/v1/entitlements/me?product=devgenie"):
        assert (await browser.get(path, headers={"Authorization": f"Bearer {ours['access_token']}"})).status_code == 401
    assert (await browser.post("/api/v1/refresh", json={"refresh_token": ours["refresh_token"]})).status_code == 401
    assert (await _refresh(browser, ours["refresh_token"])).status_code == 200  # and trying did not spend it
    url, state = await _open_from_portal(browser)
    back = _returned(await _by_code(browser, url, "ada@example.org", codes), PORTAL)
    portal = (await browser.post("/api/v1/oauth/account/callback", json={"code": back["code"], "state": state})).json()
    assert (await _refresh(browser, portal["refresh_token"])).json() == {"error": "invalid_grant"}
    assert (await browser.post("/api/v1/refresh", json={"refresh_token": portal["refresh_token"]})).status_code == 200


# --- staying signed in ---------------------------------------------------------------------------------------


async def _shift(factory, **by):
    """Move every refresh token's times into the past."""
    async with factory() as s:
        for row in (await s.execute(select(RefreshToken))).scalars():
            row.expires_at -= timedelta(**by)
            if row.rotated_at:
                row.rotated_at -= timedelta(**by)
        await s.commit()


async def test_asking_twice_within_a_minute_gives_the_same_next_token(browser, session_factory, settings, codes):
    first = await _signed_in(browser, codes)
    a = (await _refresh(browser, first["refresh_token"])).json()
    b = (await _refresh(browser, first["refresh_token"])).json()
    assert a["refresh_token"] == b["refresh_token"] != first["refresh_token"]
    assert _claims(settings, b["access_token"])["sub"] == _claims(settings, first["access_token"])["sub"]
    assert await _count(session_factory, RefreshToken) == 2
    await _shift(session_factory, seconds=61)
    assert (await _refresh(browser, first["refresh_token"])).json() == {"error": "invalid_grant"}
    assert (await _refresh(browser, a["refresh_token"])).status_code == 200  # the good one still works


@pytest.mark.parametrize("days, status", [(89, 200), (91, 400)])
async def test_ninety_days_unused(browser, session_factory, codes, days, status):
    token = (await _signed_in(browser, codes))["refresh_token"]
    token = (await _refresh(browser, token)).json()["refresh_token"]
    await _shift(session_factory, days=days)
    assert (await _refresh(browser, token)).status_code == status


@pytest.mark.parametrize("how", ["disabled", "reset", "no workspace"])
async def test_what_ends_the_sign_in(browser, session_factory, codes, how):
    first = await _signed_in(browser, codes)
    second = (await _refresh(browser, first["refresh_token"])).json()
    async with session_factory() as s:
        user = (await s.execute(select(User))).scalar_one()
        if how == "disabled":
            user.is_active = False
        elif how == "no workspace":
            await s.execute(update(Organization).values(is_active=False))
        await s.commit()
    if how == "reset":
        from app.services.token_service import TokenService
        async with session_factory() as s:
            await TokenService(s, get_settings()).revoke_all_tokens_for_user(str(user.id))
            await s.commit()
    for token in (first, second):  # also not by asking again within the minute
        assert (await _refresh(browser, token["refresh_token"])).json() == {"error": "invalid_grant"}


@pytest.mark.parametrize("start", ["app", "portal"])
@pytest.mark.parametrize("how", ["reset", "first password", "disabled"])
async def test_a_password_reset_also_ends_a_sign_in_under_way(browser, session_factory, codes, monkeypatch, start, how):
    async def reset_mail(self, to, otp):
        codes.append((to, otp))

    monkeypatch.setattr(EmailService, "send_password_reset_email", reset_mail)
    email = "ada@example.org"
    await _person(session_factory, email, password=how != "first password")
    url, state = (await _open_from_app(browser), None) if start == "app" else await _open_from_portal(browser)
    back = _returned(await _by_code(browser, url, email, codes), CALLBACK if start == "app" else PORTAL)
    if how == "disabled":
        async with session_factory() as s:
            await s.execute(update(User).values(is_active=False))
            await s.commit()
    else:
        assert (await browser.post("/api/v1/password-reset/request", json={"email": email})).status_code == 200
        r = await browser.post("/api/v1/password-reset/confirm", json={"email": email, "otp": codes[-1][1], "new_password": "AnotherPass1!"})
        assert r.status_code == 200, r.text
    if start == "app":
        assert (await _exchange(browser, back["code"])).json() == {"error": "invalid_grant"}
    else:
        r = await browser.post("/api/v1/oauth/account/callback", json={"code": back["code"], "state": back["state"]})
        assert r.status_code == 401
    assert await _count(session_factory, RefreshToken) == 0


async def test_a_password_reset_ends_a_sign_in_that_has_only_started(browser, session_factory, codes, monkeypatch):
    """Also one that is finished after the reset: whoever started it may be the person being locked out."""
    async def reset_mail(self, to, otp):
        codes.append((to, otp))

    monkeypatch.setattr(EmailService, "send_password_reset_email", reset_mail)
    email = "ada@example.org"
    await _person(session_factory, email, password=True)
    url = await _open_from_app(browser)
    await _type_address(browser, url, email)
    sign_in_code = codes[-1][1]
    await browser.post("/api/v1/password-reset/request", json={"email": email})
    r = await browser.post("/api/v1/password-reset/confirm", json={"email": email, "otp": codes[-1][1], "new_password": "AnotherPass1!"})
    assert r.status_code == 200, r.text
    back = _returned(await browser.post("/signin/code", data={"request": _request_id(url), "code": sign_in_code}))
    assert (await _exchange(browser, back["code"])).json() == {"error": "invalid_grant"}
    assert (await _signed_in(browser, codes, email))["access_token"]  # one started after it is fine


async def test_a_code_that_could_not_be_sent_cannot_be_used(browser, codes, monkeypatch):
    made = []

    async def broken(self, to, otp):
        made.append(otp)
        raise RuntimeError("mail is down")

    monkeypatch.setattr(EmailService, "send_sign_in_code_email", broken)
    url = await _open_from_app(browser)
    assert (await _type_address(browser, url, "ada@example.org")).status_code == 503
    assert (await browser.post("/signin/code", data={"request": _request_id(url), "code": made[0]})).status_code == 400


@pytest.mark.parametrize("flow", ["sign in", "reset", "change", "renew", "app refresh", "app code", "portal code", "switch off"])
async def test_the_person_is_locked_before_their_password_or_sign_ins_change(browser, session_factory, settings, codes, monkeypatch, flow):
    """The order at TokenService.lock_user. scripts/check_locks.py shows on PostgreSQL what goes wrong without it."""
    from sqlalchemy import event

    from app.security.jwt import create_access_token
    from app.services.token_service import TokenService

    async def reset_mail(self, to, otp):
        codes.append((to, otp))

    monkeypatch.setattr(EmailService, "send_password_reset_email", reset_mail)
    email, api = "ada@example.org", "/api/v1"
    user_id, org_id = await _person(session_factory, email, password=True)
    login = {"email": email, "password": "CorrectPass1!"}
    pair = (await browser.post(f"{api}/login", json=login)).json()
    app_token = (await _signed_in(browser, codes, email))["refresh_token"]
    back = _returned(await _by_code(browser, await _open_from_app(browser), email, codes))
    url, state = await _open_from_portal(browser)
    portal = _returned(await _by_code(browser, url, email, codes), PORTAL)
    fresh_code = None
    if flow == "reset":
        app.state.redis.store.clear()  # a fourth email this hour would be refused
        await browser.post(f"{api}/password-reset/request", json={"email": email})
        fresh_code = codes[-1][1]
    access, _ = create_access_token(settings, user_id, email, "admin", org_id, [])
    headers = {"Authorization": f"Bearer {access}"}
    seen, real = [], TokenService.lock_user

    async def lock_user(self, sent_id):
        seen.append("lock")
        return await real(self, sent_id)

    def record(conn, cursor, statement, *rest):
        if re.match(r"(INSERT INTO|UPDATE|DELETE FROM) (users|credentials|refresh_tokens)\b", statement):
            seen.append(statement.split("\n")[0][:60])

    monkeypatch.setattr(TokenService, "lock_user", lock_user)
    engine = session_factory.kw["bind"].sync_engine
    event.listen(engine, "before_cursor_execute", record)
    try:
        r = await {
            "sign in": lambda: browser.post(f"{api}/login", json=login),
            "reset": lambda: browser.post(f"{api}/password-reset/confirm", json={"email": email, "otp": fresh_code, "new_password": "AnotherPass1!"}),
            "change": lambda: browser.post(f"{api}/change-password", headers=headers,
                                           json={"current_password": "CorrectPass1!", "new_password": "AnotherPass1!"}),
            "renew": lambda: browser.post(f"{api}/refresh", json={"refresh_token": pair["refresh_token"]}),
            "app refresh": lambda: _refresh(browser, app_token),
            "app code": lambda: _exchange(browser, back["code"]),
            "portal code": lambda: browser.post(f"{api}/oauth/account/callback", json={"code": portal["code"], "state": state}),
            "switch off": lambda: browser.delete(f"{api}/me", headers=headers),
        }[flow]()
    finally:
        event.remove(engine, "before_cursor_execute", record)
    assert r.status_code == 200, r.text
    # Switching off writes the person's own row first, which locks it just as well.
    assert len(seen) > 1 and (seen[0] == "lock" or seen[0].startswith("UPDATE users")), seen


@pytest.mark.parametrize("way", ["reset", "change"])
async def test_a_password_change_is_timed_once_the_person_is_locked(browser, session_factory, settings, codes, monkeypatch, way):
    """Timed earlier, a return code made while it waits for the lock would look newer than the change, and survive."""
    from app.security.jwt import create_access_token
    from app.services.token_service import TokenService

    async def reset_mail(self, to, otp):
        codes.append((to, otp))

    monkeypatch.setattr(EmailService, "send_password_reset_email", reset_mail)
    email = "ada@example.org"
    user_id, org_id = await _person(session_factory, email, password=True)
    real, locked = TokenService.lock_user, []

    async def lock_user(self, sent_id):
        user = await real(self, sent_id)
        locked.append(utcnow())
        return user

    monkeypatch.setattr(TokenService, "lock_user", lock_user)
    if way == "reset":
        await browser.post("/api/v1/password-reset/request", json={"email": email})
        r = await browser.post("/api/v1/password-reset/confirm", json={"email": email, "otp": codes[-1][1], "new_password": "AnotherPass1!"})
    else:
        access, _ = create_access_token(settings, user_id, email, "admin", org_id, [])
        r = await browser.post("/api/v1/change-password", json={"current_password": "CorrectPass1!", "new_password": "AnotherPass1!"},
                               headers={"Authorization": f"Bearer {access}"})
    assert r.status_code == 200, r.text
    async with session_factory() as s:
        assert (await s.scalar(select(Credential.password_changed_at))) >= locked[0]


@pytest.mark.parametrize("who", ["operator", "themselves"])
async def test_turning_a_person_off_ends_their_sign_ins_for_good(browser, session_factory, settings, codes, who):
    """Turning them on again later does not bring an old sign-in back."""
    from app.security.jwt import create_access_token

    token = (await _signed_in(browser, codes))["refresh_token"]
    async with session_factory() as s:
        user = (await s.execute(select(User))).scalar_one()
        org = (await s.execute(select(Organization))).scalar_one()
    settings.PLATFORM_OPERATOR_USER_IDS = [str(user.id)]
    access, _ = create_access_token(settings, str(user.id), user.email, "admin", str(org.id), ["platform:admin"])
    headers = {"Authorization": f"Bearer {access}"}
    if who == "operator":
        r = await browser.patch(f"/api/v1/admin/users/{user.id}/disable", json={"disable": True}, headers=headers)
    else:
        r = await browser.delete("/api/v1/me", headers=headers)
    assert r.status_code == 200, r.text
    async with session_factory() as s:
        await s.execute(update(User).values(is_active=True))
        await s.commit()
    assert (await _refresh(browser, token)).json() == {"error": "invalid_grant"}


async def test_the_same_token_written_differently_has_the_same_successor(browser, codes):
    token = (await _signed_in(browser, codes))["refresh_token"]
    token_id, secret = token.split(".", 1)
    answers = [(await _refresh(browser, t)).json()["refresh_token"] for t in (token, f"{token_id.upper()}.{secret}")]
    assert answers[0] == answers[1]


async def test_two_portal_renewals_at_once_both_work_but_not_after_a_reset(session_factory, settings, monkeypatch):
    """Both portals sign the person out when one of two renewals is refused. Here the row changes just after the check."""
    from app.core.exceptions import AuthError
    from app.services.token_service import TokenService

    user_id, _ = await _person(session_factory, "ada@example.org")
    async with session_factory() as s:
        token = await TokenService(s, settings).create_refresh_token(user_id, None, None)
        await s.commit()
    real = TokenService.verify_refresh_token

    async def overtaken(first):
        async def verify(self, sent):
            row = await real(self, sent)
            monkeypatch.setattr(TokenService, "verify_refresh_token", real)
            async with session_factory() as other:
                await first(TokenService(other, settings))
                await other.commit()
            return row

        monkeypatch.setattr(TokenService, "verify_refresh_token", verify)
        async with session_factory() as s:
            new = await TokenService(s, settings).rotate_refresh_token(token, None, None)
            await s.commit()
            return new

    first = []

    async def renew(tokens):
        first.append(await tokens.rotate_refresh_token(token, None, None))

    token = await overtaken(renew)
    assert first
    with pytest.raises(AuthError):
        await overtaken(lambda tokens: tokens.revoke_all_tokens_for_user(user_id))


async def test_two_first_sign_ins_at_once_for_one_address(browser, session_factory, codes, monkeypatch):
    """The other one made the account a moment earlier: this one joins it instead of failing."""
    from sqlalchemy.exc import IntegrityError

    from app.services.identity_link_service import IdentityLinkService

    real, calls = IdentityLinkService.find_or_create_by_code, []

    async def late(self, email):
        calls.append(email)
        if len(calls) == 1:
            async with session_factory() as other:
                await real(IdentityLinkService(other), email)
                await other.commit()
            raise IntegrityError("insert", {}, Exception("unique"))
        return await real(self, email)

    monkeypatch.setattr(IdentityLinkService, "find_or_create_by_code", late)
    assert (await _signed_in(browser, codes))["access_token"]
    async with session_factory() as s:
        assert len((await s.execute(select(User))).scalars().all()) == 1
    assert len(calls) == 2


async def test_refreshing_works_when_the_service_started_without_redis(browser, codes):
    first = await _signed_in(browser, codes)
    app.state.redis = None
    assert (await _refresh(browser, first["refresh_token"])).status_code == 200
    assert (await _exchange(browser, "any")).status_code == 503
    assert (await browser.get("/oauth/authorize", params=_authorize())).status_code == 503
    assert (await browser.get("/api/v1/oauth/account/authorize")).status_code == 503


async def test_an_older_version_cannot_use_an_apps_token(browser, session_factory, codes):
    """Before app tokens, /refresh looked a row up by id and checked the hash of what followed the first dot. Going
    back to such a version, or running beside one, must not turn an app's token into an ordinary one."""
    from app.security.hashing import verify_token

    first = await _signed_in(browser, codes)
    second = (await _refresh(browser, first["refresh_token"])).json()
    async with session_factory() as s:
        for token in (first["refresh_token"], second["refresh_token"]):
            token_id, secret = token.split(".", 1)
            row = await s.get(RefreshToken, token_id)
            for sent in (secret, f"app-refresh:{secret}", row.token_hash, token):
                assert not verify_token(sent, row.token_hash)


async def test_refreshing_works_while_redis_is_down(browser, codes):
    token = (await _signed_in(browser, codes))["refresh_token"]
    app.state.redis = Redis.from_url("redis://127.0.0.1:1")
    assert (await _refresh(browser, token)).status_code == 200
    r = await browser.get("/oauth/authorize", params=_authorize())
    assert r.status_code == 503


@pytest.mark.parametrize("changes", [{"client_id": "someone-else"}, {"resource": "https://other.example"}, {"refresh_token": "junk"}, {"refresh_token": "a.b"}])
async def test_a_refresh_must_match(browser, codes, changes):
    token = (await _signed_in(browser, codes))["refresh_token"]
    assert (await _refresh(browser, token, **changes)).status_code == 400
    assert (await _refresh(browser, token)).status_code == 200


# --- the page ------------------------------------------------------------------------------------------------


async def test_the_page_is_safe_to_show(browser):
    r = await browser.get(await _open_from_app(browser))
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert "form-action 'self' https://accounts.google.com http://localhost:33418" in csp  # browsers check redirects too
    assert r.headers["cache-control"] == "no-store" and r.headers["referrer-policy"] == "no-referrer"
    cookie = r.headers["set-cookie"].lower()
    assert cookie.startswith("__host-") and all(x in cookie for x in ("secure", "httponly", "samesite=lax", "path=/"))
    assert "Claude Code" in r.text and "<script" not in r.text


async def test_the_page_names_the_product_its_terms_and_where_to_get_help(browser):
    page = (await browser.get(await _open_from_app(browser))).text
    assert "Sign in to Example &lt;App&gt;" in page and "New here?" in page
    assert 'By continuing you agree to the <a href="https://example.com/terms">Example &lt;App&gt; Terms</a>' in page
    assert "connecting Example &lt;App&gt; to Claude Code" in page
    url, _ = await _open_from_portal(browser)
    assert "Claude Code" not in (await browser.get(url)).text
    failed = await browser.get("/signin", params={"request": "unknown"})
    assert failed.status_code == 400
    for text in (page, failed.text):
        assert "mailto:help@example.com" in text and "<App>" not in text


async def test_only_the_browser_that_started_can_go_on(browser, codes):
    url = await _open_from_app(browser)
    rid = _request_id(url)
    await _type_address(browser, url, "ada@example.org")
    async with other_browser() as thief:
        assert (await thief.get(url)).status_code == 400
        assert (await thief.post("/signin", data={"request": rid, "email": "thief@example.org"})).status_code == 400
        assert (await thief.post("/signin/code", data={"request": rid, "code": codes[-1][1]})).status_code == 400
    _returned(await browser.post("/signin/code", data={"request": rid, "code": codes[-1][1]}))


async def test_only_the_browser_that_started_can_come_back_from_google(browser, google):
    google.update({"sub": "g", "email": "ada@gmail.com", "email_verified": True})
    r = await _type_address(browser, await _open_from_app(browser), "ada@gmail.com")
    state = parse_qs(urlparse(r.headers["location"]).query)["state"][0]
    async with other_browser() as thief:
        assert (await thief.get("/signin/google/return", params={"code": "c", "state": state})).status_code == 400
    assert (await browser.get("/signin/google/return", params={"code": "c", "state": state})).status_code == 400  # and it is spent


async def test_a_browser_without_the_pages_cookie_cannot_start_or_finish(browser, google, codes):
    """Otherwise someone could start a sign-in by hand, send the Google link to its victim, and so skip the page."""
    google.update({"sub": "g-1", "email": "ada@gmail.com", "email_verified": True})
    start = await browser.get("/oauth/authorize", params=_authorize())
    request = _request_id(start.headers["location"])
    async with other_browser() as bare:
        for path, form in (("/signin", {"email": "ada@gmail.com"}), ("/signin", {"email": "ada@example.org"}),
                           ("/signin/send", {}), ("/signin/code", {"code": "000000"})):
            assert (await bare.post(path, data={"request": request, **form})).status_code == 400
    assert codes == []
    assert (await browser.get("/signin", params={"request": request})).status_code == 200  # it still has no owner


async def test_the_page_says_the_same_whether_or_not_there_is_an_account(browser, session_factory, codes):
    await _person(session_factory, "ada@example.org")
    await _person(session_factory, "off@example.org", active=False)
    pages = []
    for email in ("ada@example.org", "new@example.org", "off@example.org"):
        url = await _open_from_app(browser)
        r = await _type_address(browser, url, email)
        pages.append((r.status_code, r.text.replace(email, "X").replace(_request_id(url), "R")))
    assert pages[0] == pages[1] == pages[2] and len(codes) == 3


async def test_five_tries_for_a_code(browser, codes):
    url = await _open_from_app(browser)
    rid = _request_id(url)
    await _type_address(browser, url, "ada@example.org")
    right = codes[-1][1]
    wrong = "000000" if right != "000000" else "111111"
    for _ in range(5):
        r = await browser.post("/signin/code", data={"request": rid, "code": wrong})
        assert r.status_code == 400 and "location" not in r.headers
    assert (await browser.post("/signin/code", data={"request": rid, "code": right})).status_code == 400


async def test_a_code_is_spent_and_so_is_the_request(browser, codes):
    url = await _open_from_app(browser)
    _returned(await _by_code(browser, url, "ada@example.org", codes))
    assert (await browser.post("/signin/code", data={"request": _request_id(url), "code": codes[-1][1]})).status_code == 400
    assert (await browser.get(url)).status_code == 400


async def test_three_codes_an_hour_for_one_address(browser, codes):
    url = await _open_from_app(browser)
    for _ in range(3):
        assert (await _type_address(browser, url, "ada@example.org")).status_code == 200
    r = await _type_address(browser, await _open_from_app(browser), "Ada@Example.org")
    assert r.status_code == 429 and len(codes) == 3


@pytest.mark.parametrize("cap", ["RATE_LIMIT_EMAILS_PER_MINUTE", "RATE_LIMIT_EMAILS_PER_HOUR"])
async def test_the_caps_for_all_sending(browser, settings, codes, cap):
    app.dependency_overrides[get_settings] = lambda: settings.model_copy(update={cap: 2})
    for n, status in ((1, 200), (2, 200), (3, 429)):
        assert (await _type_address(browser, await _open_from_app(browser), f"p{n}@example.org")).status_code == status
    r = await browser.post("/api/v1/register", json={"email": "p4@example.org", "password": "CorrectPass1!"})
    assert r.status_code == 429 and len(codes) == 2


async def test_a_team_behind_one_network_can_sign_up_together(browser, fake_redis, google, codes):
    """Only emailed codes count towards the network's limit: going to Google sends nothing."""
    async def type_address(email):
        for key in [k for k in fake_redis.store if "global" in k]:  # this is an hour's worth, not a minute's
            del fake_redis.store[key]
        return await _type_address(browser, await _open_from_app(browser), email)

    for i in range(35):
        assert (await type_address(f"p{i}@gmail.com")).status_code == 303
    for i in range(30):
        assert (await type_address(f"p{i}@example.org")).status_code == 200
    r = await type_address("p30@example.org")
    assert r.status_code == 429 and "Too many tries" in r.text and len(codes) == 30


async def test_invitations_count_towards_the_caps(browser, settings, codes, session_factory, monkeypatch):
    """Anyone can sign up and then invite, so invitations must not be a way round the caps."""
    from app.security.jwt import create_access_token

    sent = []

    async def send(self, to, org_name, token):
        sent.append(to)

    monkeypatch.setattr(EmailService, "send_invitation_email", send)
    settings.RATE_LIMIT_EMAILS_PER_HOUR = 15
    user_id, org_id = await _person(session_factory, "ada@example.org")
    access, _ = create_access_token(settings, user_id, "ada@example.org", "admin", org_id, ["invitations:write"])

    async def invite(email):
        return await browser.post(f"/api/v1/orgs/{org_id}/invite", json={"email": email, "role": "member"},
                                  headers={"Authorization": f"Bearer {access}"})

    assert [(await invite("Bob@example.org")).status_code for _ in range(4)] == [200, 200, 200, 429]
    answers = [await invite(f"p{i}@example.org") for i in range(20)]
    assert [r.status_code for r in answers] == [200] * 2 + [429] * 18  # a third of all sending, and no more
    assert "not sent" in answers[-1].json()["error"]["message"] and "within an hour" in answers[-1].json()["error"]["message"]
    assert len(sent) == 5 and await _count(session_factory, Invitation) == 5  # a refused one leaves nothing behind
    for i in range(10):  # everyone else's codes still go out, up to the cap for all
        assert (await _type_address(browser, await _open_from_app(browser), f"c{i}@example.org")).status_code == 200
    assert (await _type_address(browser, await _open_from_app(browser), "c10@example.org")).status_code == 429


async def test_an_address_that_cannot_be_one(browser, codes):
    for email in ("", "ada", "a@b", "a@b.c\r\nBcc: x@y.z", "x" * 330 + "@example.org", "<b>@example.org"):
        r = await _type_address(browser, await _open_from_app(browser), email)
        assert r.status_code == 400 and "<b>@" not in r.text
    assert codes == []


@pytest.mark.parametrize("answer, trusted", [
    ({"email": "ada@gmail.com", "email_verified": True}, True),
    ({"email": "ada@googlemail.com", "email_verified": True}, True),
    ({"email": "ada@company.example", "email_verified": True, "hd": "company.example"}, True),
    ({"email": "ada@outlook.com", "email_verified": True}, False),
    ({"email": "ada@gmail.com", "email_verified": False}, False),
    ({"email": "ada@notgmail.com", "email_verified": True}, False),
    ({"email": "ada@company.example", "email_verified": True, "hd": ""}, False),
])
async def test_when_googles_word_counts(browser, session_factory, google, answer, trusted):
    google.update({"sub": "g-1", **answer})
    url = await _open_from_app(browser)
    r = await _by_google(browser, url, "ada@gmail.com")
    if trusted:
        _returned(r if answer["email"].lower() == "ada@gmail.com" else await _go_on(browser, url, r, answer["email"]))
    else:
        assert r.status_code == 200 and "location" not in r.headers
        assert await _count(session_factory, User) == 0


async def test_a_known_google_person_whose_address_changed(browser, session_factory, settings, google):
    user_id, _ = await _person(session_factory, "old@example.org", google="g-1")
    google.update({"sub": "g-1", "email": "new@outlook.com", "email_verified": True})
    url = await _open_from_app(browser)
    back = _returned(await _go_on(browser, url, await _by_google(browser, url, "ada@gmail.com"), "new@outlook.com"))
    token = (await _exchange(browser, back["code"])).json()["access_token"]
    assert _claims(settings, token)["sub"] == user_id


async def test_google_cannot_quietly_sign_in_someone_else(browser, session_factory, settings, fake_redis, google):
    google.update({"sub": "g-other", "email": "other+<b>@gmail.com", "email_verified": True})
    url = await _open_from_app(browser)
    r = await _by_google(browser, url, "ada@gmail.com")
    assert "ada@gmail.com" in r.text and "other+&lt;b&gt;@gmail.com" in r.text and "<b>" not in r.text
    assert await _count(session_factory, User) == 0 and not [k for k in fake_redis.store if k.startswith("account:return:")]
    # Only this browser can go on, and starting again with another address forgets the one Google gave.
    async with AsyncClient(transport=ASGITransport(app=app), base_url=ISSUER) as thief:
        assert (await thief.post("/signin/google/continue", data=_agreed(url, r))).status_code == 400
    await _type_address(browser, url, "ada@gmail.com")
    assert (await browser.post("/signin/google/continue", data=_agreed(url, r))).status_code == 400
    assert await _count(session_factory, User) == 0
    _returned(await _go_on(browser, url, await _by_google(browser, url, "ada@gmail.com"), "other+&lt;b&gt;@gmail.com"))
    assert (await browser.post("/signin/google/continue", data=_agreed(url, r))).status_code == 400  # once


async def test_continue_means_the_person_the_page_named(browser, session_factory, google):
    """Two tabs of one sign-in can come back as two different Google accounts."""
    url = await _open_from_app(browser)
    google.update({"sub": "g-first", "email": "first@gmail.com", "email_verified": True})
    first = await _by_google(browser, url, "ada@gmail.com")
    google.update({"sub": "g-second", "email": "second@gmail.com"})
    second = await _by_google(browser, url, "ada@gmail.com")
    assert (await browser.post("/signin/google/continue", data=_agreed(url, first))).status_code == 400
    assert await _count(session_factory, User) == 0
    _returned(await browser.post("/signin/google/continue", data=_agreed(url, second)))


async def test_the_page_shows_what_google_said_last(browser, google, codes):
    """Someone else first and then a failure offers a code, not the first person; the other way round withdraws the code."""
    url = await _open_from_app(browser)
    google.update({"sub": "g-first", "email": "first@gmail.com", "email_verified": True})
    first = await _by_google(browser, url, "ada@gmail.com")
    sent = parse_qs(urlparse((await _type_address(browser, url, "ada@gmail.com")).headers["location"]).query)["state"][0]
    second = parse_qs(urlparse((await _type_address(browser, url, "ada@gmail.com")).headers["location"]).query)["state"][0]
    assert "Continue as" in (await browser.get("/signin/google/return", params={"code": "c", "state": sent})).text
    google["fail"] = True
    r = await browser.get("/signin/google/return", params={"code": "c", "state": second})
    assert "Email a code to ada@gmail.com" in r.text and "first@gmail.com" not in r.text
    assert (await browser.post("/signin/google/continue", data=_agreed(url, first))).status_code == 400
    google["fail"] = False
    third = parse_qs(urlparse((await _type_address(browser, url, "ada@gmail.com")).headers["location"]).query)["state"][0]
    await browser.get("/signin/google/return", params={"code": "c", "state": third})
    assert (await browser.post("/signin/send", data={"request": _request_id(url)})).status_code == 400 and codes == []


@pytest.mark.parametrize("step", ["address, Google", "address, code", "Google came back as someone else", "Google failed"])
async def test_a_finished_sign_in_stays_finished(browser, session_factory, fake_redis, google, codes, monkeypatch, step):
    """Another tab finishes it while this one is being answered: this one must not bring it back to life."""
    from app.services.account_sign_in_service import AccountSignInService

    google.update({"sub": "g-other", "email": "other@gmail.com", "email_verified": True, "fail": step == "Google failed"})
    url = await _open_from_app(browser)
    sent = await _type_address(browser, url, "ada@gmail.com")
    state = parse_qs(urlparse(sent.headers["location"]).query)["state"][0]
    real = AccountSignInService.open

    async def finished_meanwhile(self, request_id, browser_key):
        request = await real(self, request_id, browser_key)
        del fake_redis.store[f"account:request:{request_id}"]
        return request

    monkeypatch.setattr(AccountSignInService, "open", finished_meanwhile)
    if step.startswith("address"):
        email = "ada@gmail.com" if step.endswith("Google") else "ada@example.org"
        r = await browser.post("/signin", data={"request": _request_id(url), "email": email})
    else:
        r = await browser.get("/signin/google/return", params={"code": "c", "state": state})
    assert r.status_code == 400 and "run out or was already used" in r.text
    assert not [k for k in fake_redis.store if k.startswith(("account:request:", "account:otp:"))] and codes == []
    assert await _count(session_factory, User) == 0


async def test_continue_checks_again_that_google_is_enough(browser, session_factory, google):
    """Someone known only by their Google id, whose link was removed while the page waited."""
    await _person(session_factory, "old@example.org", google="g-1")
    google.update({"sub": "g-1", "email": "new@outlook.com", "email_verified": True})
    url = await _open_from_app(browser)
    r = await _by_google(browser, url, "ada@gmail.com")
    async with session_factory() as s:
        await s.execute(delete(ExternalIdentity))
        await s.commit()
    assert (await browser.post("/signin/google/continue", data=_agreed(url, r))).status_code == 400
    assert await _count(session_factory, User) == 1


async def test_after_a_google_address_changes(browser, session_factory, settings, google, codes):
    """Google finds a person by their Google id, a code finds them by the address we hold."""
    async def by_code(email):
        return _claims(settings, (await _signed_in(browser, codes, email))["access_token"])["sub"]

    async def by_google():
        url = await _open_from_app(browser)
        back = _returned(await _go_on(browser, url, await _by_google(browser, url, "typed@gmail.com"), "new@example.org"))
        return _claims(settings, (await _exchange(browser, back["code"])).json()["access_token"])["sub"]

    first, _ = await _person(session_factory, "old@example.org", google="g-ada", pro=True)
    google.update({"sub": "g-ada", "email": "new@example.org", "email_verified": True, "hd": "example.org"})
    second = await by_code("new@example.org")
    assert second != first and (await _paid_for(browser, second)).json()["tier"] != "pro"
    # Google still leads to the first account and its plan, although the new address now belongs to the second.
    assert await by_google() == first and (await _paid_for(browser, first)).json()["tier"] == "pro"
    # The address we hold stays a key to the first account, as it is for a password reset: whoever has that mailbox
    # gets in, until the address we hold is changed.
    assert await by_code("old@example.org") == first
    assert await _count(session_factory, User) == 2


async def test_a_known_google_person_without_an_address(browser, session_factory, settings, google):
    user_id, _ = await _person(session_factory, "ada@gmail.com", google="g-ada")
    google.update({"sub": "g-ada"})
    url = await _open_from_app(browser)
    back = _returned(await _go_on(browser, url, await _by_google(browser, url, "ada@gmail.com"), "the Google account you picked"))
    assert _claims(settings, (await _exchange(browser, back["code"])).json()["access_token"])["sub"] == user_id


async def test_when_google_fails_the_code_goes_to_the_address_typed(browser, google, codes):
    google["fail"] = True
    url = await _open_from_app(browser)
    await _by_google(browser, url, "ada@gmail.com")
    r = await browser.post("/signin/send", data={"request": _request_id(url), "email": "thief@example.org"})
    assert r.status_code == 200 and [to for to, _ in codes] == ["ada@gmail.com"]


async def test_no_code_for_gmail_unless_google_failed_or_if_switched_off(browser, settings, google, codes):
    url = await _open_from_app(browser)
    await _type_address(browser, url, "ada@gmail.com")
    assert (await browser.post("/signin/send", data={"request": _request_id(url)})).status_code == 400
    app.dependency_overrides[get_settings] = lambda: settings.model_copy(update={"ACCOUNT_CODE_FALLBACK": False})
    google["fail"] = True
    url = await _open_from_app(browser)
    await _by_google(browser, url, "ada@gmail.com")
    assert (await browser.post("/signin/send", data={"request": _request_id(url)})).status_code == 400
    assert codes == []


async def test_the_page_can_have_its_own_google_client(browser, settings, google, monkeypatch):
    seen = []
    real = oauth_providers.AsyncOAuth2Client

    class Client(real):
        def __init__(self, *args, **kwargs):
            seen.append((kwargs.get("client_id"), kwargs.get("client_secret")))
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(oauth_providers, "AsyncOAuth2Client", Client)
    google.update({"sub": "g-1", "email": "ada@gmail.com", "email_verified": True})
    _returned(await _by_google(browser, await _open_from_app(browser), "ada@gmail.com"))
    assert {c for c, _ in seen} == {"g-id"}
    seen.clear()
    settings.ACCOUNT_GOOGLE_CLIENT_ID, settings.ACCOUNT_GOOGLE_CLIENT_SECRET = "page-id", "page-secret"
    _returned(await _by_google(browser, await _open_from_app(browser), "ada@gmail.com"))
    assert {c for c, _ in seen} == {"page-id"} and ("page-id", "page-secret") in seen
    assert settings.GOOGLE_CLIENT_ID == "g-id"  # the older route keeps its own


async def test_without_a_google_client_gmail_gets_a_code(browser, settings, codes):
    app.dependency_overrides[get_settings] = lambda: settings.model_copy(update={"GOOGLE_CLIENT_ID": None})
    _returned(await _by_code(browser, await _open_from_app(browser), "ada@gmail.com", codes))


@pytest.mark.parametrize("off", ["person", "workspace"])
async def test_a_disabled_person_gets_nothing(browser, session_factory, codes, off):
    user_id, org_id = await _person(session_factory, "off@example.org", active=off != "person")
    if off == "workspace":
        async with session_factory() as s:
            await s.execute(update(Organization).values(is_active=False))
            await s.commit()
    r = await _by_code(browser, await _open_from_app(browser), "off@example.org", codes)
    assert r.status_code == 400 and "location" not in r.headers


async def test_a_person_disabled_after_the_code_was_made(browser, session_factory, codes):
    back = _returned(await _by_code(browser, await _open_from_app(browser), "ada@example.org", codes))
    async with session_factory() as s:
        await s.execute(update(User).values(is_active=False))
        await s.commit()
    assert (await _exchange(browser, back["code"])).json() == {"error": "invalid_grant"}


async def test_the_record_holds_no_codes_or_addresses(browser, session_factory, codes):
    tokens = await _signed_in(browser, codes)
    async with session_factory() as s:
        events = (await s.execute(select(AuditEvent))).scalars().all()
    assert {"account_code_sent", "account_sign_in"} <= {e.action for e in events}
    text = " ".join(str(e.event_metadata) for e in events)
    assert "ada@" not in text and codes[-1][1] not in re.findall(r"\b\d{6}\b", text) and tokens["refresh_token"] not in text


@pytest.mark.parametrize("wrong", [
    {"JWT_ALGORITHM": "HS256"}, {"ACCOUNT_ISSUER": "http://account.example.com"}, {"ACCOUNT_ISSUER": ISSUER + "/"},
    {"ACCOUNT_ISSUER": "https://uam.example.com"}, {"ACCOUNT_RESOURCE": None}, {"ACCOUNT_RESOURCE": "uam"},
    {"RATE_LIMIT_EMAILS_PER_MINUTE": 0}, {"RATE_LIMIT_EMAILS_PER_HOUR": 0}, {"ACCOUNT_TERMS_URL": None}, {"ACCOUNT_TERMS_URL": "javascript:x"}, {"ACCOUNT_PRODUCT_NAME": None}, {"ACCOUNT_SUPPORT_EMAIL": None},
    {"ACCOUNT_GOOGLE_CLIENT_ID": "only-half"}, {"ACCOUNT_GOOGLE_CLIENT_SECRET": "only-half"},
    {"ACCOUNT_CLIENTS": {"": CALLBACK}}, {"ACCOUNT_CLIENTS": {CLIENT: "http://example.com/back"}},
    {"ACCOUNT_CLIENTS": {CLIENT: "http://localhost.example.com/back"}}, {"ACCOUNT_PORTAL_REDIRECT_URI": "https://example.com; script-src *"},
])
def test_half_a_set_up_does_not_start(rsa_keypair, wrong):
    good = {"JWT_ALGORITHM": "RS256", "JWT_PRIVATE_KEY_PEM": rsa_keypair[0].decode(), "JWT_ISSUER": "https://uam.example.com",
            "ACCOUNT_ISSUER": ISSUER, "ACCOUNT_RESOURCE": RESOURCE, "ACCOUNT_CLIENTS": {CLIENT: CALLBACK}, "RATE_LIMIT_EMAILS_PER_MINUTE": 9, "RATE_LIMIT_EMAILS_PER_HOUR": 33,
            "ACCOUNT_PRODUCT_NAME": "Example <App>", "ACCOUNT_TERMS_URL": "https://example.com/terms", "ACCOUNT_SUPPORT_EMAIL": "help@example.com"}
    Settings(**good)
    with pytest.raises(ValueError):
        Settings(**{**good, **wrong})
