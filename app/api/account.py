"""Our own sign-in page, and sign-in for apps that hold no secret. All of it answers 404 until ACCOUNT_ISSUER is set."""
from __future__ import annotations

import secrets
from html import escape
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.exceptions import AppError, NotFoundError, RateLimitError
from app.db.session import get_session
from app.services.account_sign_in_service import SCOPES, AccountSignInService, OAuthError
from app.services.rate_limit_service import limit_by_address

router = APIRouter(include_in_schema=False)

# "__Host-": set by this host only, over https only, for the whole site. No page of another site can send it with a form.
BROWSER_COOKIE = "__Host-signin"


def switched_on(settings: Settings = Depends(get_settings)) -> Settings:
    if not settings.ACCOUNT_ISSUER:
        raise NotFoundError()
    return settings


def _service(
    request: Request, session: AsyncSession = Depends(get_session), settings: Settings = Depends(switched_on)
) -> AccountSignInService:
    return AccountSignInService(session, settings, request.app.state.redis)


_STYLE = """
body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:#f1f5f9;color:#0f172a}
main{box-sizing:border-box;width:100%;max-width:420px;padding:32px;background:#fff;border:1px solid #cbd5e1;border-radius:12px}
h1{margin:0;font-size:1.5rem}h1+p{margin-top:4px}p{line-height:1.5;margin:12px 0}label{display:block;margin:16px 0 6px;font-weight:600}
input,button{box-sizing:border-box;width:100%;padding:12px;font-size:1rem;border-radius:8px}
input{border:1px solid #64748b}button{margin-top:16px;border:0;background:#1d4ed8;color:#fff;font-weight:600;cursor:pointer}
button.quiet{background:#fff;color:#1d4ed8;border:1px solid #1d4ed8}.error{color:#b91c1c}.note{font-size:.9rem;color:#475569}
"""


def _page(settings: Settings, body: str, status: int = 200) -> HTMLResponse:
    product, support = escape(settings.ACCOUNT_PRODUCT_NAME), escape(settings.ACCOUNT_SUPPORT_EMAIL)
    html = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>Sign in to {product}</title>"
        f"<style>{_STYLE}</style></head><body><main><h1>Sign in to {product}</h1><p>with your SmartGenie account</p>{body}"
        f'<p class="note">Stuck? Email <a href="mailto:{support}">{support}</a></p></main></body></html>'
    )
    # Some browsers apply form-action to where a form's answer redirects as well, so the return addresses are listed.
    returns = {settings.ACCOUNT_PORTAL_REDIRECT_URI, *settings.ACCOUNT_CLIENTS.values()} - {None, ""}
    origins = sorted({"{0.scheme}://{0.netloc}".format(urlparse(url)) for url in returns})
    return HTMLResponse(html, status_code=status, headers={
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; "
        f"form-action 'self' https://accounts.google.com {' '.join(origins)}",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
    })


def _error(message: str | None) -> str:
    return f'<p class="error" role="alert">{escape(message)}</p>' if message else ""


def _form(action: str, request_id: str, fields: str) -> str:
    return f'<form method="post" action="{action}"><input type="hidden" name="request" value="{escape(request_id)}">{fields}</form>'


def _address_page(settings: Settings, request_id: str, request: dict, error: str | None = None, status: int = 200) -> HTMLResponse:
    product = escape(settings.ACCOUNT_PRODUCT_NAME)
    warning = (
        f'<p class="note">You are connecting {product} to Claude Code. Go on only if you started this yourself, on this computer. '
        "Never send anyone the address this page returns you to.</p>"
    ) if request.get("client_id") else ""
    new = "<p>New here? Just type your address: we'll create a free account.</p>"
    terms = f'<p class="note">By continuing you agree to the <a href="{escape(settings.ACCOUNT_TERMS_URL)}">{product} Terms</a>.</p>'
    return _page(settings, _error(error) + new + _form("/signin", request_id, (
        '<label for="email">Your email address</label>'
        '<input id="email" name="email" type="email" autocomplete="email" maxlength="320" required autofocus>'
        "<button>Continue</button>"
    )) + terms + warning, status)


def _code_page(settings: Settings, request_id: str, request: dict, error: str | None = None, status: int = 200) -> HTMLResponse:
    return _page(settings, (
        f"<p>We sent a code to <strong>{escape(request['email'])}</strong>. It can take a minute, and may be in your junk folder.</p>"
    ) + _error(error) + _form("/signin/code", request_id, (
        '<label for="code">Code from the email</label>'
        '<input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="12" required autofocus>'
        "<button>Sign in</button>"
    )) + f'<p class="note"><a href="/signin?request={escape(request_id)}">Use another address, or send a new code</a></p>', status)


def _google_failed_page(settings: Settings, request_id: str, request: dict) -> HTMLResponse:
    offer = _form("/signin/send", request_id, f"<button>Email a code to {escape(request['email'])}</button>")
    return _page(
        settings,
        _error("Google could not sign you in with this address.")
        + (offer if settings.ACCOUNT_CODE_FALLBACK else "")
        + f'<p class="note"><a href="/signin?request={escape(request_id)}">Try again</a></p>',
    )


def _someone_else_page(settings: Settings, request_id: str, request: dict) -> HTMLResponse:
    """Never sign anyone in as somebody they did not type without saying so: a browser can reuse the wrong account."""
    who = escape(request["google"]["email"] or "the Google account you picked")
    return _page(settings, (
        f"<p>You typed <strong>{escape(request['email'])}</strong>, but Google signed you in as <strong>{who}</strong>.</p>"
    ) + _form("/signin/google/continue", request_id, (
        f'<input type="hidden" name="shown" value="{escape(request["google"]["shown"])}"><button>Continue as {who}</button>'
    ))
        + f'<p class="note"><a href="/signin?request={escape(request_id)}">Use another address</a></p>')


def _go(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})


def _browser(request: Request) -> str:
    return request.cookies.get(BROWSER_COOKIE, "")


async def _limit_sends(request: Request) -> None:
    """A whole team can share one network address, so this is well above one person's use."""
    await limit_by_address(request, "account_send", 30, 3600)


TOO_MANY = "Too many tries. Please wait a while and try again."


def _words(exc: AppError) -> str:
    return TOO_MANY if isinstance(exc, RateLimitError) else exc.detail


@router.get("/.well-known/oauth-authorization-server")
async def description(settings: Settings = Depends(switched_on)) -> dict:
    issuer = settings.ACCOUNT_ISSUER
    return {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/oauth/authorize",
        "token_endpoint": f"{issuer}/oauth/token",
        "jwks_uri": f"{issuer}/.well-known/jwks.json",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": list(SCOPES),
        "authorization_response_iss_parameter_supported": True,
    }


@router.get("/oauth/authorize")
async def authorize(
    request: Request, settings: Settings = Depends(switched_on), service: AccountSignInService = Depends(_service)
) -> Response:
    try:
        return _go(await service.start_from_app(dict(request.query_params)))
    except AppError as exc:
        return _page(settings, _error(_words(exc)), exc.status_code)


@router.post("/oauth/token")
async def token(request: Request, service: AccountSignInService = Depends(_service)) -> JSONResponse:
    form = {k: v for k, v in (await request.form()).items() if isinstance(v, str)}
    try:
        answer, status = await service.token(form), 200
    except OAuthError as exc:
        answer, status = {"error": exc.error}, 400
    return JSONResponse(answer, status_code=status, headers={"Cache-Control": "no-store"})


@router.get("/signin")
async def page(
    request: Request, settings: Settings = Depends(switched_on), service: AccountSignInService = Depends(_service)
) -> Response:
    request_id = request.query_params.get("request", "")
    browser = _browser(request) or secrets.token_urlsafe(32)
    try:
        response = _address_page(settings, request_id, await service.open(request_id, browser))
    except AppError as exc:
        return _page(settings, _error(_words(exc)), exc.status_code)
    if not _browser(request):
        response.set_cookie(BROWSER_COOKIE, browser, max_age=86400, secure=True, httponly=True, samesite="lax", path="/")
    return response


@router.post("/signin")
async def give_address(
    request: Request, request_id: str = Form("", alias="request"), email: str = Form(""),
    settings: Settings = Depends(switched_on), service: AccountSignInService = Depends(_service),
) -> Response:
    try:
        signing_in = await service.open(request_id, _browser(request))
    except AppError as exc:
        return _page(settings, _error(_words(exc)), exc.status_code)
    try:
        google = await service.give_address(request_id, signing_in, email)
        if not google:
            await _limit_sends(request)
            await service.send_code(request_id, signing_in)
    except AppError as exc:
        return _address_page(settings, request_id, signing_in, _words(exc), exc.status_code)
    return _go(google) if google else _code_page(settings, request_id, signing_in)


@router.post("/signin/send")
async def send_code(
    request: Request, request_id: str = Form("", alias="request"),
    settings: Settings = Depends(switched_on), service: AccountSignInService = Depends(_service),
) -> Response:
    try:
        signing_in = await service.open(request_id, _browser(request))
        await _limit_sends(request)
        await service.send_after_google_failed(request_id, signing_in)
    except AppError as exc:
        return _page(settings, _error(_words(exc)), exc.status_code)
    return _code_page(settings, request_id, signing_in)


@router.post("/signin/code")
async def give_code(
    request: Request, request_id: str = Form("", alias="request"), code: str = Form(""),
    settings: Settings = Depends(switched_on), service: AccountSignInService = Depends(_service),
) -> Response:
    try:
        signing_in = await service.open(request_id, _browser(request))
    except AppError as exc:
        return _page(settings, _error(_words(exc)), exc.status_code)
    try:
        return _go(await service.give_code(request_id, signing_in, code))
    except AppError as exc:
        if "email" not in signing_in:
            return _address_page(settings, request_id, signing_in, _words(exc), exc.status_code)
        return _code_page(settings, request_id, signing_in, _words(exc), exc.status_code)


@router.get("/signin/google/return")
async def google_return(
    request: Request, settings: Settings = Depends(switched_on), service: AccountSignInService = Depends(_service)
) -> Response:
    query = request.query_params
    try:
        request_id, signing_in, url = await service.back_from_google(query.get("state", ""), query.get("code", ""), _browser(request))
    except AppError as exc:
        return _page(settings, _error(_words(exc)), exc.status_code)
    if url:
        return _go(url)
    return (_someone_else_page if signing_in.get("google") else _google_failed_page)(settings, request_id, signing_in)


@router.post("/signin/google/continue")
async def google_continue(
    request: Request, request_id: str = Form("", alias="request"), shown: str = Form(""),
    settings: Settings = Depends(switched_on), service: AccountSignInService = Depends(_service),
) -> Response:
    try:
        return _go(await service.go_on_as_google_says(request_id, await service.open(request_id, _browser(request)), shown))
    except AppError as exc:
        return _page(settings, _error(_words(exc)), exc.status_code)
