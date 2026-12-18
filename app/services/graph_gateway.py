"""Pinned-directory Graph reads and exact, confirmed object deletion."""
from __future__ import annotations

import asyncio
import logging
import math
import time
import uuid
from urllib.parse import urlsplit, parse_qsl, urlencode, quote

import httpx

from app.utils.security import normalize_email

# Request URLs contain personal directory object IDs.
for _name in ("httpx", "httpcore"):
    logging.getLogger(_name).setLevel(logging.WARNING)


class GraphError(Exception):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def canonical_uuid(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


class GraphGateway:
    def __init__(self, settings):
        self.settings = settings
        self._access_token = None
        self._token_until = 0

    def configured(self):
        s = self.settings
        if not (canonical_uuid(s.REMOVAL_GRAPH_TENANT_ID) and
                canonical_uuid(s.REMOVAL_GRAPH_CLIENT_ID) and
                s.REMOVAL_GRAPH_CLIENT_SECRET and s.REMOVAL_GRAPH_IDENTITY_ISSUER):
            raise GraphError("graph_unconfigured")

    async def _request(self, method, url, **kwargs):
        try:
            # asyncio also bounds the entire response body, beyond per-I/O timeouts.
            async with asyncio.timeout(10):
                async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
                    return await client.request(method, url, **kwargs)
        except (TimeoutError, httpx.TimeoutException):
            raise GraphError("graph_timeout") from None
        except Exception:
            raise GraphError("graph_unavailable") from None

    def _status(self, response, expected):
        if response.status_code in expected:
            return
        if response.status_code == 401:
            raise GraphError("graph_unauthorized")
        if response.status_code == 403:
            raise GraphError("graph_forbidden")
        if response.status_code == 429 or response.status_code >= 500:
            raise GraphError("graph_unavailable")
        raise GraphError("graph_invalid_response")

    def _json(self, response):
        try:
            value = response.json()
        except (ValueError, UnicodeError):
            raise GraphError("graph_invalid_response") from None
        if not isinstance(value, dict):
            raise GraphError("graph_invalid_response")
        return value

    async def _token(self):
        self.configured()
        if self._access_token and time.monotonic() < self._token_until:
            return self._access_token
        tenant = self.settings.REMOVAL_GRAPH_TENANT_ID
        response = await self._request("POST", f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token", data={
            "grant_type": "client_credentials", "scope": "https://graph.microsoft.com/.default",
            "client_id": self.settings.REMOVAL_GRAPH_CLIENT_ID,
            "client_secret": self.settings.REMOVAL_GRAPH_CLIENT_SECRET,
        })
        self._status(response, {200})
        body = self._json(response)
        token, expires = body.get("access_token"), body.get("expires_in")
        token_type = body.get("token_type", "Bearer")
        if (not isinstance(token, str) or not token or isinstance(expires, bool) or
                not isinstance(expires, (int, float)) or not math.isfinite(expires) or expires <= 0 or
                not isinstance(token_type, str) or token_type.lower() != "bearer"):
            raise GraphError("graph_invalid_response")
        self._access_token, self._token_until = token, time.monotonic() + expires - 60
        return token

    async def _get(self, url):
        token = await self._token()
        return await self._request("GET", url, headers={"Authorization": f"Bearer {token}"})

    def _object(self, obj):
        if not isinstance(obj, dict) or not canonical_uuid(obj.get("id")) or not isinstance(obj.get("identities"), list):
            raise GraphError("graph_invalid_response")
        for identity in obj["identities"]:
            if not isinstance(identity, dict) or any(not isinstance(identity.get(k), str) for k in
                                                    ("signInType", "issuer", "issuerAssignedId")):
                raise GraphError("graph_invalid_response")
        return obj

    def matches(self, obj, email):
        return any(identity["signInType"] == "emailAddress" and
                   identity["issuer"] == self.settings.REMOVAL_GRAPH_IDENTITY_ISSUER and
                   normalize_email(identity["issuerAssignedId"]) == email
                   for identity in obj["identities"])

    def _page_url(self, url):
        if not isinstance(url, str):
            raise GraphError("graph_invalid_response")
        try:
            parts = urlsplit(url)
            if (parts.scheme != "https" or parts.netloc != "graph.microsoft.com" or
                    parts.path != "/v1.0/users" or parts.fragment):
                raise GraphError("graph_invalid_response")
        except ValueError:
            raise GraphError("graph_invalid_response") from None
        # Canonicalise query ordering to detect loops to the original URL too.
        return (parts.path, tuple(sorted(parse_qsl(parts.query))))

    async def discover(self, email, linked_ids):
        self.configured()
        found = set()
        # Graph filters on the exact local-account identity; never page through the whole tenant.
        # OData string literals escape a single quote by doubling it.
        literal = lambda value: "'" + value.replace("'", "''") + "'"
        query = urlencode({"$select": "id,identities", "$filter": (
            f"identities/any(c:c/issuerAssignedId eq {literal(email)} and "
            f"c/issuer eq {literal(self.settings.REMOVAL_GRAPH_IDENTITY_ISSUER)})")}, quote_via=quote, safe="$,")
        url = "https://graph.microsoft.com/v1.0/users?" + query
        seen = set()
        while url is not None:
            key = self._page_url(url)
            if key in seen:
                raise GraphError("graph_invalid_response")
            seen.add(key)
            response = await self._get(url)
            self._status(response, {200})
            body = self._json(response)
            if not isinstance(body.get("value"), list):
                raise GraphError("graph_invalid_response")
            for value in body["value"]:
                obj = self._object(value)
                if self.matches(obj, email):
                    found.add(obj["id"])
            url = body.get("@odata.nextLink")
            if "@odata.nextLink" in body and url is None:
                raise GraphError("graph_invalid_response")
        for object_id in linked_ids:
            if not canonical_uuid(object_id):
                raise GraphError("identity_ambiguous")
            obj = await self.get_object(object_id)
            if obj is not None and not self.matches(obj, email):
                raise GraphError("identity_ambiguous")
            found.add(object_id)
        return sorted(found)

    async def get_object(self, object_id):
        if not canonical_uuid(object_id):
            raise GraphError("graph_invalid_response")
        response = await self._get(f"https://graph.microsoft.com/v1.0/users/{object_id}")
        self._status(response, {200, 404})
        if response.status_code == 404:
            return None
        obj = self._object(self._json(response))
        if obj["id"] != object_id:
            raise GraphError("graph_invalid_response")
        return obj

    async def delete(self, object_id):
        token = await self._token()
        response = await self._request("DELETE", f"https://graph.microsoft.com/v1.0/users/{object_id}",
                                       headers={"Authorization": f"Bearer {token}"})
        self._status(response, {204, 404})

    async def delete_confirmed(self, object_id):
        self.configured()
        if await self.get_object(object_id) is None:
            return "already_absent_confirmed"
        await self.delete(object_id)
        if await self.get_object(object_id) is not None:
            raise GraphError("graph_invalid_response")
        return "deleted_confirmed"
