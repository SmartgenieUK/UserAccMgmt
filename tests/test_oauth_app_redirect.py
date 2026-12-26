"""An app names itself at authorize; UAM looks up where to send the browser back. No request supplies an address."""
from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import pytest

from app.core.config import Settings, get_settings
from app.core.exceptions import AuthError
from app.main import app as _app
from app.services.oauth_providers import OAuthUserInfo
from tests.test_oauth import FakeOAuthProvider, _build_oauth_service

PORTAL = "https://devgenie.example/portal/callback"
AI3C = "https://ai3c.example/signed-in"


@pytest.fixture()
async def authorize(client):
    settings = get_settings().model_copy(update={
        "ENTRA_TENANT_DOMAIN": "testtenant", "ENTRA_TENANT_ID": "tid", "ENTRA_CLIENT_ID": "cid",
        "ENTRA_REDIRECT_URI": PORTAL, "OAUTH_APP_REDIRECT_URIS": {"ai3c": AI3C},
    })
    _app.dependency_overrides[get_settings] = lambda: settings

    async def call(**params):
        return await client.get("/api/v1/oauth/entra_external/authorize", params=params)

    return call


def _redirect(response) -> list[str]:
    assert response.status_code == 200, response.text
    return parse_qs(urlparse(response.json()["authorization_url"]).query)["redirect_uri"]


async def test_a_named_app_gets_its_own_return_address(authorize):
    assert _redirect(await authorize(app="ai3c")) == [AI3C]


async def test_no_app_name_keeps_the_provider_default(authorize):
    assert _redirect(await authorize()) == [PORTAL]


@pytest.mark.parametrize("name", ["unknown", "", "AI3C", AI3C])
async def test_an_app_not_on_the_list_is_refused(authorize, name):
    r = await authorize(app=name)
    assert (r.status_code, r.json()["error"]["code"]) == (422, "app_not_allowed")


async def test_an_address_in_the_request_is_never_used(authorize):
    assert _redirect(await authorize(app="ai3c", redirect_uri="https://evil.example/")) == [AI3C]


def test_the_list_is_read_from_the_environment_as_json(monkeypatch):
    monkeypatch.setenv("OAUTH_APP_REDIRECT_URIS", '{"ai3c": "%s"}' % AI3C)
    assert Settings().OAUTH_APP_REDIRECT_URIS == {"ai3c": AI3C}


class _RecordingProvider(FakeOAuthProvider):
    exchanged_with: str | None = None

    async def exchange_code(self, code, redirect_uri, code_verifier=None):
        self.exchanged_with = redirect_uri
        return {}


def _service(session):
    info = OAuthUserInfo(sub="app-sub", email="app@example.com", email_verified=True, name="A", picture=None)
    provider = _RecordingProvider(user_info=info)
    return _build_oauth_service(session, provider), provider


@pytest.mark.parametrize("sent", [None, AI3C])
async def test_the_callback_uses_the_address_saved_at_authorize(db_session, sent):
    service, provider = _service(db_session)
    _, state = await service.authorization_url("google", AI3C)
    await service.callback("google", code="x", state=state, redirect_uri=sent)
    assert provider.exchanged_with == AI3C


async def test_the_callback_refuses_a_different_address(db_session):
    service, provider = _service(db_session)
    _, state = await service.authorization_url("google", AI3C)
    with pytest.raises(AuthError) as refused:
        await service.callback("google", code="x", state=state, redirect_uri="https://evil.example/")
    assert refused.value.code == "oauth_redirect_mismatch"
    assert provider.exchanged_with is None
