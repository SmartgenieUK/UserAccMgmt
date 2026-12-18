"""CR-254 pinned-tenant Graph witnesses through the real removal routes.

The gateway's wire protocol is the contract; no private gateway method names are
assumed. The shared harness installs httpx.MockTransport before any request.
"""
from __future__ import annotations

import importlib
import importlib.util
from urllib.parse import urlsplit

import httpx
import pytest
import sqlalchemy as sa

from app.models import ExternalIdentity, ExternalProvider
from tests.test_account_removal import (
    GRAPH_SECRET, GRAPH_TOKEN, ISSUER, ROOT, TENANT, _expect, _id, _receipt,
    _refusal, _run, _variants, removal_env,
)


def _graph_capability():
    spec = importlib.util.find_spec("app.services.graph_gateway")
    assert spec is not None, "BRIEF-312 Graph gateway capability is required"
    return importlib.import_module("app.services.graph_gateway")


def _page(objects, next_link=None):
    value = {"value": objects}
    if next_link is not None:
        value["@odata.nextLink"] = next_link
    return value


@_variants("G1", "G2")
async def test_exact_verified_paged_set(removal_env, monkeypatch, mutation):
    _graph_capability()
    e = removal_env

    async def witness():
        await e.reset()
        email = e.target["email"]
        first, second = e.object_ids
        absent_link = _id("linked-already-absent")
        controls = [
            {"id": _id("mail-only"), "identities": [], "mail": email, "displayName": email, "otherMails": [email]},
            e.graph.identity(_id("partial"), "prefix-" + email + "-suffix"),
            e.graph.identity(_id("alias"), email.replace("@", "+alias@")),
            e.graph.identity(_id("wrong-issuer"), email, issuer="another.onmicrosoft.com"),
            e.graph.identity(_id("federated"), email, sign_in_type="federated"),
        ]
        e.graph.objects[first] = e.graph.identity(first, "  TARGET@REMOVAL.EXAMPLE  ")
        e.graph.objects[second] = e.graph.identity(second, email)
        for obj in controls:
            e.graph.objects[obj["id"]] = obj
        # Repeated IDs are deduplicated, not treated as evidence of a new user.
        e.graph.pages = [
            _page([e.graph.objects[first], *controls], "https://graph.microsoft.com/v1.0/users?page=1&$select=id,identities"),
            _page([e.graph.objects[second], e.graph.objects[first]], "https://graph.microsoft.com/v1.0/users?page=2&$select=id,identities"),
            _page([]),
        ]
        async with e.sessions() as session:
            session.add(ExternalIdentity(user_id=e.target["user_id"], provider=ExternalProvider.ENTRA_EXTERNAL,
                                         provider_user_id=absent_link, email=email))
            await session.commit()
        e.object_ids.append(absent_link)
        before = await e.snapshot(operations=False)
        response = await e.preview()
        assert response.status_code == 201, "exact Graph set: complete verified scan must permit preview"
        data = response.json()
        assert data["target"]["entra_object_ids"] == sorted(e.object_ids), "exact Graph set: all pages, exact identities and absent links must form one unique set"
        assert await e.snapshot(operations=False) == before and not e.graph.mutations
        scanned = [url for method, url in e.graph.calls if method == "GET" and urlsplit(url).path == "/v1.0/users"]
        assert len(scanned) == 3, "exact Graph set: consume every page including empty terminal page"
        assert any(urlsplit(url).path == f"/v1.0/users/{absent_link}" for _, url in e.graph.calls)
        operation_id = data["operation_id"]
        await e.awaiting_product(operation_id)
        assert all(obj["id"] in e.graph.objects for obj in controls), "exact Graph set: mail, alias, partial and foreign-issuer controls must survive"
        assert {urlsplit(url).path.rsplit("/", 1)[-1] for _, url in e.graph.mutations} == {first, second}
        _receipt(_expect(await e.complete(operation_id), 200))
        # Empty is meaningful only after a successful complete scan.
        await e.reset()
        e.graph.objects.clear()
        e.object_ids.clear()
        await e.start()
        assert any(urlsplit(url).path == "/v1.0/users" for _, url in e.graph.calls)

    await _run(e, monkeypatch, mutation, witness, "exact Graph set:")


@_variants()
async def test_link_ambiguity(removal_env, monkeypatch, mutation):
    _graph_capability()
    e = removal_env
    for scenario in ("mismatched_email", "wrong_issuer", "federated_only", "foreign_owner", "invalid_uuid", "tenant_disagrees"):
        await e.reset()
        linked_id = _id("linked-object")
        owner = e.other if scenario == "foreign_owner" else e.target
        async with e.sessions() as session:
            session.add(ExternalIdentity(user_id=owner["user_id"], provider=ExternalProvider.ENTRA_EXTERNAL,
                provider_user_id="not-a-canonical-uuid" if scenario == "invalid_uuid" else linked_id,
                email=e.target["email"]))
            await session.commit()
        if scenario != "invalid_uuid":
            obj = e.graph.identity(linked_id, e.target["email"])
            if scenario == "mismatched_email":
                obj = e.graph.identity(linked_id, "someone-else@removal.example", mail=e.target["email"])
            elif scenario == "wrong_issuer":
                obj = e.graph.identity(linked_id, e.target["email"], issuer="foreign.onmicrosoft.com")
            elif scenario == "federated_only":
                obj = {"id": linked_id, "identities": [], "mail": e.target["email"], "displayName": e.target["email"]}
            e.graph.objects[linked_id] = obj
        if scenario == "tenant_disagrees":
            e.settings = e.settings.model_copy(update={"ENTRA_TENANT_ID": _id("different-entra-tenant")})
        before = await e.snapshot()
        _refusal(await e.preview(), "identity_ambiguous")
        assert await e.snapshot() == before and not e.graph.mutations, f"ambiguous linked identity must refuse without mutation: {scenario}"
    # A consistent linked object and a directory match may be the same UUID.
    await e.reset()
    async with e.sessions() as session:
        session.add(ExternalIdentity(user_id=e.target["user_id"], provider=ExternalProvider.ENTRA_EXTERNAL,
                                     provider_user_id=e.object_ids[0], email=e.target["email"]))
        await session.commit()
    await e.start()


@_variants("G4")
async def test_delete_confirmed_absence(removal_env, monkeypatch, mutation):
    _graph_capability()
    e = removal_env

    async def witness():
        await e.reset()
        operation_id = await e.start()
        e.graph.calls.clear()
        await e.awaiting_product(operation_id)
        for object_id in e.object_ids:
            actions = [method for method, url in e.graph.calls if urlsplit(url).path == f"/v1.0/users/{object_id}"]
            assert actions[-3:] == ["GET", "DELETE", "GET"], "confirmed Graph absence: GET/DELETE/GET404 is required"
            assert object_id not in e.graph.objects
        # An execution GET404 is itself sufficient; do not DELETE again.
        # Stop at object 2 first, so prepare/UAM checkpoints are durable; then
        # let that frozen object disappear before the new request.
        await e.reset()
        operation_id = await e.start()
        first, second = sorted(e.object_ids)
        second_path = f"/v1.0/users/{second}"
        e.graph.overrides[("GET", second_path)] = httpx.ReadTimeout("synthetic retry")
        assert (await e.execute(operation_id)).status_code == 503
        e.graph.objects.pop(second, None)
        e.graph.overrides.clear()
        e.graph.calls.clear()
        await e.awaiting_product(operation_id)
        assert not e.graph.mutations, "confirmed Graph absence: retry GET404 must not issue DELETE"
        op = await e.operation(operation_id)
        objects = {o["object_id"]: o for o in op["entra_objects"]}
        assert objects[second]["outcome"] == "already_absent_confirmed"
        # DELETE204 without subsequent GET404 is never enough.
        await e.reset()
        operation_id = await e.start()
        e.graph.delete_keeps_object = True
        response = await e.execute(operation_id)
        op = await e.operation(operation_id)
        assert response.status_code == 503 and op["entra_delete_state"] != "done", "confirmed Graph absence: 204 alone must leave stage unfinished"
        assert op["product_erase_state"] == "pending" and op["state"] != "complete"
        assert any(o["state"] != "done" for o in op["entra_objects"])
        e.graph.delete_keeps_object = False
        await e.awaiting_product(operation_id)
        _receipt(_expect(await e.complete(operation_id), 200))

    await _run(e, monkeypatch, mutation, witness, "confirmed Graph absence:")


@_variants()
async def test_graph_failures(removal_env, monkeypatch, mutation):
    _graph_capability()
    e = removal_env
    failures = [
        (httpx.ReadTimeout("private graph body " + GRAPH_SECRET), "graph_timeout"),
        (httpx.ConnectError("private graph token " + GRAPH_TOKEN), "graph_unavailable"),
        (httpx.Response(401), "graph_unauthorized"), (httpx.Response(403), "graph_forbidden"),
        (httpx.Response(429), "graph_unavailable"), (httpx.Response(500), "graph_unavailable"),
        (httpx.Response(503), "graph_unavailable"),
        (httpx.Response(200, content=b"not json"), "graph_invalid_response"),
        (httpx.Response(200, json={"unexpected": []}), "graph_invalid_response"),
        (httpx.Response(200, json={"value": "not an array"}), "graph_invalid_response"),
        (httpx.Response(200, json={"value": [{"id": "not-uuid", "identities": []}]}), "graph_invalid_response"),
    ]
    for answer, reason in failures:
        await e.reset()
        e.graph.overrides[("GET", "/v1.0/users")] = answer
        before = await e.snapshot()
        response = await e.preview()
        _refusal(response, reason, 503)
        assert await e.snapshot() == before and not e.graph.mutations
        assert GRAPH_SECRET not in response.text and GRAPH_TOKEN not in response.text
    # Failure during either GET or DELETE must never be an absence checkpoint.
    for method in ("GET", "DELETE"):
        for answer, reason in failures[:7]:
            await e.reset()
            operation_id = await e.start()
            object_id = sorted(e.object_ids)[0]
            e.graph.overrides[(method, f"/v1.0/users/{object_id}")] = answer
            response = await e.execute(operation_id)
            _refusal(response, reason, 503, operation_id=operation_id)
            op = await e.operation(operation_id)
            assert op["uam_delete_state"] == "done"
            assert op["entra_delete_state"] != "done" and op["entra_delete_finished_at"] is None
            assert op["product_erase_state"] == "pending" and op["scope_snapshot"] is not None
            assert next(o for o in op["entra_objects"] if o["object_id"] == object_id)["state"] != "done"
    for status, body, reason in ((401, {}, "graph_unauthorized"), (403, {}, "graph_forbidden"),
                                 (503, {}, "graph_unavailable"), (200, {}, "graph_invalid_response"),
                                 (200, {"access_token": GRAPH_TOKEN, "expires_in": "bad"}, "graph_invalid_response")):
        await e.reset()
        e.graph.token_status, e.graph.token_body = status, body
        before = await e.snapshot()
        _refusal(await e.preview(), reason, 503)
        assert await e.snapshot() == before


@_variants("G3", "G5")
async def test_credentials_and_nextlinks(removal_env, monkeypatch, mutation):
    _graph_capability()
    e = removal_env

    async def witness():
        for missing in ("REMOVAL_GRAPH_TENANT_ID", "REMOVAL_GRAPH_CLIENT_ID", "REMOVAL_GRAPH_CLIENT_SECRET", "REMOVAL_GRAPH_IDENTITY_ISSUER"):
            await e.reset()
            e.settings = e.settings.model_copy(update={missing: None})
            before = await e.snapshot()
            _refusal(await e.preview(), "graph_unconfigured", 503)
            assert await e.snapshot() == before and not e.graph.calls
        await e.reset()
        e.http_options.clear()
        response = await e.preview()
        token_calls = [url for method, url in e.graph.calls if urlsplit(url).hostname == "login.microsoftonline.com"]
        assert token_calls and all(urlsplit(url).path == f"/{TENANT}/oauth2/v2.0/token" for url in token_calls), "Graph credential boundary: token must use configured tenant"
        _expect(response, 201)
        assert e.http_options and all(not options.get("follow_redirects", False) for options in e.http_options), "Graph credential boundary: redirects must be disabled"
        # A second authenticated scan should reuse the unexpired token where
        # the gateway is retained; never persist the token to the journal.
        op_id = response.json()["operation_id"]
        await e.awaiting_product(op_id)
        op = await e.operation(op_id)
        assert GRAPH_TOKEN not in str(op) and GRAPH_SECRET not in str(op)
        for link in (
            "http://graph.microsoft.com/v1.0/users?page=1",
            "https://evil.example/v1.0/users?page=1",
            "https://graph.microsoft.com.evil.example/v1.0/users?page=1",
            "https://graph.microsoft.com:444/v1.0/users?page=1",
            "https://user:password@graph.microsoft.com/v1.0/users?page=1",
            "https://graph.microsoft.com/v1.0/deletedItems?page=1",
            "https://graph.microsoft.com/v1.0/users/other?page=1",
            "https://graph.microsoft.com/v1.0/users?page=1#fragment",
            "//evil.example/v1.0/users", "/v1.0/users?page=1", 42,
        ):
            await e.reset()
            e.graph.pages = [_page([], link)]
            before = await e.snapshot()
            response = await e.preview()
            contacted = [urlsplit(url) for method, url in e.graph.calls if "login.microsoftonline.com" not in url]
            assert all(u.scheme == "https" and u.netloc == "graph.microsoft.com" and u.path == "/v1.0/users" for u in contacted), "Graph credential boundary: nextLink must never forward credentials to another origin or path"
            _refusal(response, "graph_invalid_response", 503)
            assert await e.snapshot() == before and not e.graph.mutations
        # A nextLink back to the original filtered query (parameters reordered) is a loop.
        original = str(httpx.URL("https://graph.microsoft.com/v1.0/users", params={
            "$filter": f"identities/any(c:c/issuerAssignedId eq '{e.target['email']}' and c/issuer eq '{ISSUER}')",
            "$select": "id,identities"}))
        for malformed in (
            [_page([], original)],
            [_page([], "https://graph.microsoft.com/v1.0/users?page=1"), {"missing_value": []}],
            [_page([], "https://graph.microsoft.com/v1.0/users?page=1"), _page([], "https://graph.microsoft.com/v1.0/users?page=1")],
        ):
            await e.reset()
            e.graph.pages = malformed
            before = await e.snapshot()
            _refusal(await e.preview(), "graph_invalid_response", 503)
            assert await e.snapshot() == before
            assert len(e.graph.calls) <= 4, "pagination loop must be bounded"
        # Redirects from token, list, and object responses must not be followed.
        for endpoint in ("token", "list", "object"):
            await e.reset()
            if endpoint == "object":
                operation_id = await e.start()
                e.graph.overrides[("GET", f"/v1.0/users/{sorted(e.object_ids)[0]}")] = httpx.Response(302, headers={"Location": "https://evil.example/steal"})
                response = await e.execute(operation_id)
            else:
                if endpoint == "token":
                    e.graph.token_status = 302
                else:
                    e.graph.overrides[("GET", "/v1.0/users")] = httpx.Response(302, headers={"Location": "https://evil.example/steal"})
                response = await e.preview()
            assert response.status_code == 503
            assert all(urlsplit(url).hostname in ("login.microsoftonline.com", "graph.microsoft.com") for _, url in e.graph.calls), "Graph credential boundary: redirects must not forward credentials"

    await _run(e, monkeypatch, mutation, witness, "Graph credential boundary:")
