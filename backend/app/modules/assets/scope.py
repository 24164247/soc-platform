"""نطاق بيانات الأصول — الشرط الوحيد الذي تُترجم إليه مجموعات RBAC."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import Principal
from app.db.models.assets import AssetGroupMember


def visible_asset_ids(principal: Principal) -> Any:
    """Subquery لعضوية الأصول المسموح بها، أو ``None`` للوصول الكامل."""
    if principal.is_unrestricted:
        return None
    return select(AssetGroupMember.asset_id).where(
        AssetGroupMember.asset_group_id.in_(principal.data_scope_group_ids or frozenset())
    )


async def asset_is_visible(
    session: AsyncSession,
    asset_id: uuid.UUID,
    principal: Principal,
) -> bool:
    if principal.is_unrestricted:
        return True
    groups = principal.data_scope_group_ids or frozenset()
    if not groups:
        return False
    row = (
        await session.execute(
            select(AssetGroupMember.asset_id).where(
                AssetGroupMember.asset_id == asset_id,
                AssetGroupMember.asset_group_id.in_(groups),
            ).limit(1)
        )
    ).scalar_one_or_none()
    return row is not None
