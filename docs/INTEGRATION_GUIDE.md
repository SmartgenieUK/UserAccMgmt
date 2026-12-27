# Integrating an app with UAM sign-in

For developers of apps that sign people in through UAM (Cerebro, DevGenie and others). It covers the
sign-in routes, the kinds of account they create, and every error the sign-in and reset calls return, with
what to show the person. The error codes here are taken from the code (`app/services/auth_service.py`,
`app/services/oauth_service.py`, `app/services/token_service.py`, `app/core/hooks.py`); if they disagree
with another document, this one and the code win.

## 1. The rule that matters most: switch on `error.code`, not the HTTP status

Every UAM error has the same body:

```json
{"error": {"code": "otp_invalid", "message": "Invalid or expired code"}}
```

Show the person a message chosen from `error.code`. Do not choose it from the HTTP status, and do not
show one generic message for every failure. The same status covers different problems (a 422 from reset
can be a wrong code, a weak password or an unknown account), and the same code can come with different
statuses (`otp_invalid` is 422 from reset and email verification, but 401 from `/oauth/verify`).

A request whose body is malformed (a missing field, an invalid email) is rejected before UAM's own checks,
with FastAPI's standard 422 body (`{"detail": [...]}`), not the shape above. Treat that as a bug in the
calling app.

## 2. Sign-in routes and the accounts they create

UAM has four ways to sign in. They create accounts that look the same in UAM, but **only the first gives
the account a UAM password.**

| Route | Calls | What the person sees | UAM password? |
|---|---|---|---|
| UAM email and password | `POST /api/v1/register`, `/verify-email`, `/login` | Your own form | Yes |
| SmartGenie sign-in (Entra External ID, provider `entra_external`) | `GET /api/v1/oauth/entra_external/authorize`, then `POST .../callback` | SmartGenie's page at `<tenant>.ciamlogin.com`; any email address works, including Gmail and Hotmail | **No** |
| Microsoft account (provider `microsoft`) | `/oauth/microsoft/...` | Microsoft's own sign-in (personal or work account) | **No** |
| Google (provider `google`) | `/oauth/google/...` | Google's sign-in | **No** |

What this means for your screens:

- **Name the routes so people can tell them apart.** "SmartGenie sign-in" (Entra) and "Microsoft account"
  are different routes. Both run on Microsoft technology, but a person who signed up on the SmartGenie
  page cannot sign in with a Microsoft-account button. Do not label both "Microsoft".
- **A password set on the SmartGenie (Entra) page is not a UAM password.** It is kept by Entra and only
  works on that page. A UAM password only works with `POST /api/v1/login`.
- **One person, one email, one UAM account.** If someone signs in through several routes with the same
  verified email, UAM links them to the same account. One exception protects against account theft: if an
  account was registered with a password but its email was never verified, a verified Entra, Microsoft or
  Google sign-in for that email takes the account over and **removes that unverified password**.
- **An account made through Entra, Microsoft or Google can get a UAM password through "forgot password"**
  (section 4). Until it does, `/login` answers `invalid_credentials` for it, as for a wrong password.

## 3. UAM email and password

### Register: `POST /api/v1/register` → 201

Body: `email`, `password`, optional `display_name`, `org_name`. A 6-digit code is emailed; the account
cannot sign in until it is verified.

| Status | `error.code` | Meaning | Show |
|---|---|---|---|
| 409 | `email_exists` | The email already has an account | "This email already has an account. Sign in, or reset your password." |
| 422 | `password_too_short`, `password_too_long`, `password_upper_required`, `password_lower_required`, `password_digit_required`, `password_special_required` | Password policy (section 6) | The specific rule that failed |
| 422 | `email_domain_not_allowed` | The deployment only accepts some email domains | "This email domain can't be used here." |
| 429 | `rate_limited` | More than 5 sign-ups an hour from one network, or 3 emails an hour to the address | "Too many attempts. Try again later." |

### Verify the email: `POST /api/v1/verify-email` → 200

Body: `email`, `otp`. Resend with `POST /api/v1/resend-verification` (body: `email`).

| Status | `error.code` | Meaning | Show |
|---|---|---|---|
| 422 | `otp_invalid` | Wrong code, or the code is used or expired (codes last 10 minutes, work once, and stop working after 5 wrong tries) | "That code didn't work. Check it, or send a new one." |
| 422 | `user_not_found` | No account for this email | Same message as `otp_invalid`, so the page does not reveal which emails have accounts |

Resend can answer 429 `rate_limited`: more than 3 resends an hour from one network, or 3 emails an hour to the
address. Show "Too many codes sent. Try again in an hour."

### Sign in: `POST /api/v1/login` → 200 with tokens

Body: `email`, `password`, optional `org_id`.

| Status | `error.code` | Meaning | Show |
|---|---|---|---|
| 401 | `invalid_credentials` | Wrong password, **no account for this email, or an account with no UAM password** (made through Entra, Microsoft or Google), or a disabled account. UAM does not say which, on purpose. | "Email or password not recognised. If you usually use SmartGenie, Microsoft or Google sign-in, use that, or set a UAM password with Forgot password." |
| 401 | `email_not_verified` | Registered but not verified | "Verify your email first" and offer to resend the code |
| 401 | `account_locked` | 5 wrong passwords for this email from one network, or 50 from any: locked for 15 minutes, for that network or for everyone. An email with no account gets the same answer. Setting a new password with Forgot password unlocks it at once on the network the person reset it from; social sign-in is not locked | "Too many attempts. Try again in 15 minutes, or reset your password on this device." |
| 401 | `org_membership_missing` | The person is not in the `org_id` given, or it is switched off. Without `org_id`: they have no active organisation | With `org_id`: sign in without it, or with one from `/api/v1/orgs`. Without: "We couldn't sign you in. Contact support." |
| 429 | `rate_limited` | More than 10 sign-ins a minute from one network | "Too many attempts. Wait a minute." |
| 503 | `temporarily_unavailable` | A service UAM depends on is down. Registering, sign-in through any provider, and emailed codes can all answer this; the person did nothing wrong | "Something's wrong on our side. Try again in a minute." |

## 4. Forgot password

### Ask for a code: `POST /api/v1/password-reset/request` → always 200

Body: `email`. **The answer is 200 whether or not the email has an account**, so a stranger cannot find out
which emails are registered. A code is only emailed when the account exists. Say so on the page: "If this
email has a UAM account, we've sent a code."

| Status | `error.code` | Meaning | Show |
|---|---|---|---|
| 429 | `rate_limited` | More than 5 requests an hour from this network, or 3 emails an hour to this address | "Too many codes sent. Try again in an hour." |

### Set the password: `POST /api/v1/password-reset/confirm` → 200

Body: `email`, `otp`, `new_password`. A valid code sets the password. If the account has no UAM password yet
(made through Entra, Microsoft or Google), the code sets its first one. Either way, the person is signed out
everywhere, and signs in with `/login` and the new password.

| Status | `error.code` | Meaning | Show |
|---|---|---|---|
| 422 | `password_*` (see section 6) | Password policy; **the code has not been used**, so the person can fix the password and press the button again | The specific rule that failed |
| 422 | `otp_invalid` | Wrong code, or the code is used or expired (10 minutes, single use, stops working after 5 wrong tries) | "That code didn't work. Check it, or ask for a new one." |
| 422 | `user_not_found` | No account for this email | Same message as `otp_invalid` |
| 429 | `rate_limited` | Too many attempts | "Too many attempts. Try again later." |

Check the password against section 6 in your form before sending, so people rarely see a policy error.

## 5. SmartGenie (Entra), Microsoft and Google sign-in

1. `GET /api/v1/oauth/{provider}/authorize` returns `authorization_url` and `state`. Send the person to the URL.
   People return to the provider's one configured address. An app with its own return address adds `?app=<name>`;
   an operator first adds that name and exact address to UAM's `OAUTH_APP_REDIRECT_URIS` setting, and registers
   the address with the provider.
2. When they come back with `code` and `state`, call `POST /api/v1/oauth/{provider}/callback` with both.
3. The answer is one of:
   - **200 with tokens**: signed in.
   - **202 `{"status": "verification_required", "pending_id": "...", "email_hint": "s•••@gmail.com"}`**:
     the provider did not confirm the email, so UAM emailed a 6-digit code. Ask for it and call
     `POST /api/v1/oauth/verify` with `pending_id` and `otp`. That returns 200 with tokens.

Google's word on an address counts only for Gmail and for domains Google hosts. Someone new with a Google account on
any other address gets the 202 answer.

Our own sign-in page works the same way with provider `account`: `GET /api/v1/oauth/account/authorize`, then
`POST /api/v1/oauth/account/callback`. It proves the address itself, so it never answers 202. It answers 422 until an
operator switches it on.

| Call | Status | `error.code` | Meaning | Show |
|---|---|---|---|---|
| callback | 401 | `oauth_state_invalid` | The `state` is unknown or older than 10 minutes, or the page was reloaded | "Sign-in took too long. Start again." |
| callback | 401 | `oauth_email_unverified` | The provider gave no email address | "Your account didn't share an email address." |
| callback or verify | 401 | `identity_link_unverified` | The sign-in belongs to a UAM account that cannot be used with it. UAM does not say why, on purpose | "We couldn't link this sign-in. Contact support." |
| callback | 401 | `otp_unavailable` | The code store is down | "Sign-in is unavailable. Try again shortly." |
| authorize | 401 | `oauth_redirect_missing` | The deployment has no redirect address for this provider | A configuration fault: report it |
| callback | 401 | `oauth_redirect_mismatch` | A `redirect_uri` was sent that is not the one this sign-in started with. It is optional: leave it out | An app bug |
| authorize | 422 | `app_not_allowed` | The `app` name is not in UAM's list | An app bug, or a configuration fault: report it |
| authorize | 422 | `domain_hint_not_allowed` | `domain_hint` is not accepted for this provider | An app bug |
| verify | 401 | `otp_invalid` | Wrong, used or expired code; after 5 wrong tries the pending sign-in is closed | "That code didn't work." After 5 tries: "Start sign-in again." |
| callback or verify | 409 | `org_missing` | The account has no active organisation | "We couldn't sign you in. Contact support." |

## 6. Password policy

12 to 128 characters, with at least one uppercase letter, one lowercase letter, one digit and one symbol.
The codes are `password_too_short`, `password_too_long`, `password_upper_required`,
`password_lower_required`, `password_digit_required` and `password_special_required`.

## 7. Tokens

The access token lasts 15 minutes; the refresh token lasts 7 days. Renew with `POST /api/v1/refresh`
(body: `refresh_token`; a browser app can instead send the refresh cookie with its CSRF header).

To renew into a particular organisation, add its `org_id` to the body. The new access token carries that
organisation and the person's role there. Without `org_id`, the token is for the first active
organisation they joined, so send it on every renewal, not only when switching. If a renewal with `org_id` is refused with a
row marked *, the refresh token sent is not used up.

| Status | `error.code` | Meaning | Show |
|---|---|---|---|
| 401 | `refresh_invalid` | Not a valid refresh token, or the account has been disabled | Sign the person in again |
| 401 | `refresh_expired` | Expired, or revoked (for example by a password reset) | Sign the person in again |
| 401 | `org_membership_missing` * | The person is not a member of that `org_id`, or it is switched off. Without `org_id`: they have no active organisation | Switching: stay in the current organisation; "You don't have access to that workspace." If the current one is refused: renew without `org_id`, and if that is refused too, sign the person in again |
| 422 | none (`detail` list) * | `org_id` is not a valid id | An app fault: fix the request |

### Apps that hold no secret (Claude Code)

`GET /.well-known/oauth-authorization-server` on the sign-in page's own address describes the service (404 while it is
off). It is a standard OAuth code sign-in with PKCE S256, and errors at the token endpoint are OAuth's own. The access
token lasts 60 minutes and is good for one product address only; it carries the person's id and no email, role or plan.
Each refresh gives a new refresh token. Asking again within 60 seconds gives the same one; later, the old one is
refused. A sign-in ends after 90 days without use, on a password reset, and when the account is disabled or removed.
These refresh tokens do not work at `/api/v1/refresh`, and that route's tokens do not work here.

To try it on your own machine with a pretend Google and mailbox: `python scripts/local_sign_in.py`.

## 8. Limits at a glance

| What | Limit |
|---|---|
| Emailed codes | 6 digits, 10 minutes, single use |
| Emails to one address, codes and invitations together | 3 an hour |
| Invitations, when all sending is capped | a third of the hourly cap; a refused one answers 429 and is not sent |
| Reset requests from one network | 5 an hour |
| Codes sent by the sign-in page to people on one network | 30 an hour |
| Sign-ins from one network | 10 a minute |
| Wrong passwords before lock (sign-in, change password and change email count together) | 5 from one network or 50 in all, then locked 15 minutes or until a password reset |
| Sign-in round trip (`state`) | 10 minutes |
