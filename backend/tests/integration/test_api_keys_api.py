"""اختبارات مفاتيح الـ API: الإصدار، النطاقات، والإبطال."""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.asyncio


async def test_an_issued_key_is_returned_once_and_authenticates_with_its_scopes(
    client, admin_auth
) -> None:
    created = await client.post(
        "/api/v1/api-keys",
        headers=admin_auth,
        json={"name": "project-2", "scopes": ["assets:read"]},
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["token"].startswith("soc_")
    assert body["prefix"] == body["token"][:12]
    assert body["scopes"] == ["assets:read"]

    allowed = await client.get(
        "/api/v1/assets", headers={"X-API-Key": body["token"]}
    )
    assert allowed.status_code == 200, allowed.text

    denied = await client.get(
        "/api/v1/events", headers={"X-API-Key": body["token"]}
    )
    assert denied.status_code == 403, denied.text

    listed = await client.get("/api/v1/api-keys", headers=admin_auth)
    assert listed.status_code == 200
    prefixed = [item for item in listed.json() if item["id"] == body["id"]]
    assert prefixed and "token" not in prefixed[0]

    revoked = await client.delete(
        f"/api/v1/api-keys/{body['id']}", headers=admin_auth
    )
    assert revoked.status_code == 200
    assert revoked.json()["is_active"] is False

    after_revoke = await client.get(
        "/api/v1/assets", headers={"X-API-Key": body["token"]}
    )
    assert after_revoke.status_code == 401


async def test_unknown_scopes_are_rejected(client, admin_auth) -> None:
    response = await client.post(
        "/api/v1/api-keys",
        headers=admin_auth,
        json={"name": "bad", "scopes": ["root:everything"]},
    )
    assert response.status_code == 422
    assert response.json()["errors"][0]["field"] == "scopes"
