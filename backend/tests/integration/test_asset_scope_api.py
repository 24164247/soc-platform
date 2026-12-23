"""اختبارات نطاق بيانات الأصول والتنبيهات عبر مجموعات RBAC."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import delete, select

from app.core.constants import AlertStatus, SystemRole
from app.db.models.alerts import AlertState
from app.db.models.identity import Role, RoleDataScope

pytestmark = pytest.mark.asyncio


async def _narrow_role_to_group(db_session, role_name: str, group_id: uuid.UUID) -> None:
    role = (
        await db_session.execute(select(Role).where(Role.name == role_name))
    ).scalar_one()
    await db_session.execute(
        delete(RoleDataScope).where(RoleDataScope.role_id == role.id)
    )
    db_session.add(RoleDataScope(role_id=role.id, asset_group_id=group_id))
    await db_session.flush()


async def test_assets_and_alerts_are_filtered_by_the_role_group(
    client, admin_auth, analyst_auth, db_session, asset
) -> None:
    group = await client.post(
        "/api/v1/assets/groups",
        headers=admin_auth,
        json={"name": f"scope-{uuid.uuid4().hex[:8]}"},
    )
    assert group.status_code == 201, group.text
    group_id = group.json()["id"]

    hidden = await client.post(
        "/api/v1/assets",
        headers=admin_auth,
        json={"name": "hidden-asset", "asset_type": "server"},
    )
    assert hidden.status_code == 201, hidden.text
    hidden_id = hidden.json()["id"]

    added = await client.post(
        f"/api/v1/assets/groups/{group_id}/members",
        headers=admin_auth,
        json={"asset_ids": [str(asset.id)]},
    )
    assert added.status_code == 200, added.text

    now = datetime.now(UTC)
    db_session.add_all(
        [
            AlertState(
                alert_id=f"alert-visible-{uuid.uuid4().hex[:8]}",
                rule_id="100001",
                title="visible",
                severity="high",
                risk_score=80,
                status=AlertStatus.NEW.value,
                dedup_key=f"visible-{uuid.uuid4()}",
                first_seen=now,
                last_seen=now,
                asset_id=asset.id,
            ),
            AlertState(
                alert_id=f"alert-hidden-{uuid.uuid4().hex[:8]}",
                rule_id="100001",
                title="hidden",
                severity="high",
                risk_score=80,
                status=AlertStatus.NEW.value,
                dedup_key=f"hidden-{uuid.uuid4()}",
                first_seen=now,
                last_seen=now,
                asset_id=uuid.UUID(hidden_id),
            ),
        ]
    )
    await db_session.flush()
    await _narrow_role_to_group(db_session, str(SystemRole.ANALYST_L1), uuid.UUID(group_id))

    assets = await client.get("/api/v1/assets", headers=analyst_auth)
    assert assets.status_code == 200, assets.text
    names = {item["name"] for item in assets.json()["items"]}
    assert "test-asset-01" in names
    assert "hidden-asset" not in names

    alerted = await client.get("/api/v1/alerts", headers=analyst_auth)
    assert alerted.status_code == 200, alerted.text
    titles = {item["title"] for item in alerted.json()["items"]}
    assert "visible" in titles
    assert "hidden" not in titles

    hidden_detail = await client.get(
        f"/api/v1/assets/{hidden_id}", headers=analyst_auth
    )
    assert hidden_detail.status_code == 404
