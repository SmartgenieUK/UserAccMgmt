"""An account made by an Entra sign-in has no UAM password; "forgot password" sets its first one.

Live, 2026-12-15: an Entra-only account asked for a reset, got the emailed code, and entered it within a minute.
The confirm used the code up, then refused (user_not_found: no credential to replace), and the retry said
"Invalid or expired code". The emailed code proves the address, as for any reset, so it sets a first password.
"""
from __future__ import annotations

import pytest

from app.services.email_service import EmailService
from tests.test_platform_operator import env  # noqa: F401  (the Entra sign-in fixture)

NEW_PASSWORD = "BrandNewPass1!"


@pytest.fixture()
def reset_codes(monkeypatch):
    captured: list[str] = []

    async def _capture(self, to_email, otp):
        captured.append(otp)

    monkeypatch.setattr(EmailService, "send_password_reset_email", _capture)
    return captured


@pytest.mark.asyncio
async def test_forgot_password_sets_a_first_password_on_an_entra_only_account(client, env, reset_codes):  # noqa: F811
    email = "entra.only@example.com"
    await env.oauth_signup("oid-entra-only", email)
    assert (await client.post("/api/v1/login", json={"email": email, "password": NEW_PASSWORD})).status_code == 401

    assert (await client.post("/api/v1/password-reset/request", json={"email": email})).status_code == 200
    confirm = await client.post(
        "/api/v1/password-reset/confirm", json={"email": email, "otp": reset_codes[-1], "new_password": NEW_PASSWORD}
    )
    assert confirm.status_code == 200, confirm.text

    login = await client.post("/api/v1/login", json={"email": email, "password": NEW_PASSWORD})
    assert login.status_code == 200, login.text
