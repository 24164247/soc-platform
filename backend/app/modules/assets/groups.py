"""مجموعات الأصول — واجهة إدارة نطاق بيانات الأدوار."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import record_audit
from app.core.constants import AuditAction
from app.core.dependencies import Principal
from app.core.exceptions import ConflictError, NotFoundError, ValidationFailedError
from app.db.models.assets import Asset, AssetGroup, AssetGroupMember
from app.db.models.identity import RoleDataScope
from app.modules.assets.schemas import (
    AssetGroupCreate,
    AssetGroupUpdate,
)


async def _get_group(session: AsyncSession, group_id: uuid.UUID) -> AssetGroup:
    group = (
        await session.execute(
            select(AssetGroup).where(
                AssetGroup.id == group_id,
                AssetGroup.deleted_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if group is None:
        raise NotFoundError("مجموعة الأصول غير موجودة")
    return group


async def _assert_no_cycle(
    session: AsyncSession,
    group: AssetGroup,
    parent_id: uuid.UUID | None,
) -> None:
    seen = {group.id}
    current = parent_id
    while current is not None:
        if current in seen:
            raise ValidationFailedError("parent_id يُنشئ حلقة في شجرة المجموعات")
        seen.add(current)
        parent = await _get_group(session, current)
        current = parent.parent_id


async def list_asset_groups_service(session: AsyncSession) -> list[AssetGroup]:
    result = await session.execute(
        select(AssetGroup)
        .where(AssetGroup.deleted_at.is_(None))
        .order_by(AssetGroup.name)
    )
    return list(result.scalars().all())


async def create_asset_group_service(
    session: AsyncSession,
    payload: AssetGroupCreate,
    principal: Principal,
) -> AssetGroup:
    if payload.parent_id is not None:
        await _get_group(session, payload.parent_id)
    duplicate = (
        await session.execute(
            select(AssetGroup.id).where(
                AssetGroup.name == payload.name,
                AssetGroup.deleted_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if duplicate is not None:
        raise ConflictError("اسم مجموعة الأصول مستخدم بالفعل")

    group = AssetGroup(
        id=uuid.uuid4(),
        name=payload.name,
        parent_id=payload.parent_id,
        description=payload.description,
        is_system=False,
    )
    session.add(group)
    await session.flush()
    await record_audit(
        session,
        action=AuditAction.CREATE,
        resource_type="asset_group",
        resource_id=group.id,
        actor=principal,
        after={"name": group.name, "parent_id": group.parent_id},
    )
    await session.commit()
    return group


async def update_asset_group_service(
    session: AsyncSession,
    group_id: uuid.UUID,
    payload: AssetGroupUpdate,
    principal: Principal,
) -> AssetGroup:
    group = await _get_group(session, group_id)
    data = payload.model_dump(exclude_unset=True)

    if group.is_system and ("name" in data or "parent_id" in data):
        raise ValidationFailedError("لا يمكن تغيير اسم أو أب المجموعة النظامية")

    if "parent_id" in data:
        if data["parent_id"] is not None:
            await _get_group(session, data["parent_id"])
        await _assert_no_cycle(session, group, data["parent_id"])

    if "name" in data:
        duplicate = (
            await session.execute(
                select(AssetGroup.id).where(
                    AssetGroup.name == data["name"],
                    AssetGroup.deleted_at.is_(None),
                    AssetGroup.id != group.id,
                )
            )
        ).scalar_one_or_none()
        if duplicate is not None:
            raise ConflictError("اسم مجموعة الأصول مستخدم بالفعل")

    before = {
        "name": group.name,
        "parent_id": group.parent_id,
        "description": group.description,
    }
    for field, value in data.items():
        setattr(group, field, value)
    await session.flush()
    await record_audit(
        session,
        action=AuditAction.UPDATE,
        resource_type="asset_group",
        resource_id=group.id,
        actor=principal,
        before=before,
        after=data,
    )
    await session.commit()
    return group


async def delete_asset_group_service(
    session: AsyncSession,
    group_id: uuid.UUID,
    principal: Principal,
) -> None:
    group = await _get_group(session, group_id)
    if group.is_system:
        raise ValidationFailedError("لا يمكن حذف المجموعة النظامية")
    children = (
        await session.execute(
            select(AssetGroup.id)
            .where(
                AssetGroup.parent_id == group.id,
                AssetGroup.deleted_at.is_(None),
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if children is not None:
        raise ConflictError("لا يمكن حذف مجموعة لها فروع")
    scoped = (
        await session.execute(
            select(RoleDataScope.role_id).where(RoleDataScope.asset_group_id == group.id).limit(1)
        )
    ).scalar_one_or_none()
    if scoped is not None:
        raise ConflictError("المجموعة مستخدمة في نطاق دور — أزل النطاق أولاً")

    group.deleted_at = datetime.now(UTC)
    await session.execute(
        delete(AssetGroupMember).where(AssetGroupMember.asset_group_id == group.id)
    )
    await record_audit(
        session,
        action=AuditAction.DELETE,
        resource_type="asset_group",
        resource_id=group.id,
        actor=principal,
        before={"name": group.name},
        after={"deleted": True},
    )
    await session.commit()


async def list_group_members_service(
    session: AsyncSession,
    group_id: uuid.UUID,
    *,
    page: int = 1,
    page_size: int = 100,
) -> dict[str, Any]:
    await _get_group(session, group_id)
    rows = (
        await session.execute(
            select(AssetGroupMember.asset_id)
            .join(Asset, Asset.id == AssetGroupMember.asset_id)
            .where(
                AssetGroupMember.asset_group_id == group_id,
                Asset.deleted_at.is_(None),
            )
            .order_by(Asset.name)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    ).scalars().all()
    total = len(rows)
    return {"group_id": group_id, "asset_ids": list(rows), "total": total}


async def add_group_members_service(
    session: AsyncSession,
    group_id: uuid.UUID,
    asset_ids: list[uuid.UUID],
    principal: Principal,
) -> dict[str, Any]:
    await _get_group(session, group_id)
    existing_assets: set[uuid.UUID] = set(
        (
            await session.execute(
                select(Asset.id).where(
                    Asset.id.in_(asset_ids),
                    Asset.deleted_at.is_(None),
                )
            )
        ).scalars().all()
    )
    missing = [str(asset_id) for asset_id in asset_ids if asset_id not in existing_assets]
    if missing:
        raise ValidationFailedError("أصول غير موجودة", errors=[
            {"field": "asset_ids", "message": f"asset not found: {asset_id}", "type": "value_error"}
            for asset_id in missing
        ])

    if existing_assets:
        await session.execute(
            insert(AssetGroupMember)
            .values(
                [
                    {"asset_group_id": group_id, "asset_id": asset_id}
                    for asset_id in sorted(existing_assets, key=str)
                ]
            )
            .on_conflict_do_nothing()
        )
    total = (
        await session.execute(
            select(func.count())
            .select_from(AssetGroupMember)
            .where(AssetGroupMember.asset_group_id == group_id)
        )
    ).scalar_one()
    await record_audit(
        session,
        action=AuditAction.UPDATE,
        resource_type="asset_group_members",
        resource_id=group_id,
        actor=principal,
        after={"asset_ids": [str(asset_id) for asset_id in sorted(existing_assets, key=str)]},
    )
    await session.commit()
    return {
        "group_id": group_id,
        "added": len(existing_assets),
        "total": total,
    }


async def remove_group_member_service(
    session: AsyncSession,
    group_id: uuid.UUID,
    asset_id: uuid.UUID,
    principal: Principal,
) -> None:
    await _get_group(session, group_id)
    result = await session.execute(
        delete(AssetGroupMember).where(
            AssetGroupMember.asset_group_id == group_id,
            AssetGroupMember.asset_id == asset_id,
        )
    )
    if not getattr(result, "rowcount", 0):
        raise NotFoundError("الأصل ليس عضواً في هذه المجموعة")
    await record_audit(
        session,
        action=AuditAction.UPDATE,
        resource_type="asset_group_members",
        resource_id=group_id,
        actor=principal,
        before={"asset_id": str(asset_id)},
        after={"removed": True},
    )
    await session.commit()
