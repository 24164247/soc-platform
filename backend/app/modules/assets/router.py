"""مسارات الأصول."""
from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import Principal, require_permission
from app.db.dependency import get_db_session
from app.modules.assets.groups import (
    add_group_members_service,
    create_asset_group_service,
    delete_asset_group_service,
    list_asset_groups_service,
    list_group_members_service,
    remove_group_member_service,
    update_asset_group_service,
)
from app.modules.assets.schemas import (
    AssetCreate,
    AssetGroupCreate,
    AssetGroupMemberAdd,
    AssetGroupMembersResponse,
    AssetGroupRead,
    AssetGroupUpdate,
    AssetImportRequest,
    AssetImportResult,
    AssetListItem,
    AssetListResponse,
    AssetRiskResponse,
    AssetTimelineResponse,
    AssetUpdate,
)
from app.modules.assets.service import (
    create_asset_service,
    delete_asset_service,
    get_asset_item_service,
    get_asset_risk_service,
    get_asset_timeline_service,
    import_assets_service,
    list_assets_service,
    update_asset_service,
)

router = APIRouter(prefix="/assets", tags=["الأصول"])


@router.get("", response_model=AssetListResponse)
async def list_assets(
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:read")),
    search: str | None = Query(None, description="بحث بالاسم"),
    asset_type: str | None = Query(None, description="فلترة بالنوع"),
    status: str | None = Query(None, description="فلترة بالحالة"),
    environment: str | None = Query(None, description="فلترة بالبيئة"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
) -> AssetListResponse:
    """يسترجع قائمة الأصول النشطة."""
    return await list_assets_service(
        session,
        principal,
        search=search,
        asset_type=asset_type,
        status=status,
        environment=environment,
        page=page,
        page_size=page_size,
    )


@router.get("/groups", response_model=list[AssetGroupRead])
async def list_asset_groups(
    session: AsyncSession = Depends(get_db_session),
    _authorize: Principal = Depends(require_permission("assets:read")),
) -> list[AssetGroupRead]:
    """مجموعات الأصول التي تُعرَّف بها نطاقات الأدوار."""
    groups = await list_asset_groups_service(session)
    return [AssetGroupRead.model_validate(group) for group in groups]


@router.post("/groups", response_model=AssetGroupRead, status_code=201)
async def create_asset_group(
    payload: AssetGroupCreate,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:write")),
) -> AssetGroupRead:
    group = await create_asset_group_service(session, payload, principal)
    return AssetGroupRead.model_validate(group)


@router.patch("/groups/{group_id}", response_model=AssetGroupRead)
async def update_asset_group(
    group_id: UUID,
    payload: AssetGroupUpdate,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:write")),
) -> AssetGroupRead:
    group = await update_asset_group_service(session, group_id, payload, principal)
    return AssetGroupRead.model_validate(group)


@router.delete("/groups/{group_id}", status_code=204)
async def delete_asset_group(
    group_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:write")),
) -> None:
    await delete_asset_group_service(session, group_id, principal)


@router.get("/groups/{group_id}/members", response_model=AssetGroupMembersResponse)
async def list_asset_group_members(
    group_id: UUID,
    page: int = Query(1, ge=1),
    page_size: int = Query(100, ge=1, le=500),
    session: AsyncSession = Depends(get_db_session),
    _authorize: Principal = Depends(require_permission("assets:read")),
) -> AssetGroupMembersResponse:
    result = await list_group_members_service(
        session, group_id, page=page, page_size=page_size
    )
    return AssetGroupMembersResponse(**result)


@router.post("/groups/{group_id}/members", response_model=dict[str, Any])
async def add_asset_group_members(
    group_id: UUID,
    payload: AssetGroupMemberAdd,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:write")),
) -> dict[str, Any]:
    return await add_group_members_service(
        session, group_id, payload.asset_ids, principal
    )


@router.delete("/groups/{group_id}/members/{asset_id}", status_code=204)
async def remove_asset_group_member(
    group_id: UUID,
    asset_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:write")),
) -> None:
    await remove_group_member_service(session, group_id, asset_id, principal)


@router.get("/{asset_id}", response_model=AssetListItem)
async def get_asset(
    asset_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:read")),
) -> AssetListItem:
    """يسترجع أصلاً واحداً ضمن نطاق الدور."""
    return await get_asset_item_service(session, asset_id, principal)


@router.get("/{asset_id}/timeline", response_model=AssetTimelineResponse)
async def asset_timeline(
    asset_id: UUID,
    limit: int = Query(50, ge=1, le=500),
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:read")),
) -> AssetTimelineResponse:
    """أحداث وتنبيهات الأصل مرتبة زمنياً."""
    return await get_asset_timeline_service(session, asset_id, principal, limit=limit)


@router.get("/{asset_id}/risk", response_model=AssetRiskResponse)
async def asset_risk(
    asset_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:read")),
) -> AssetRiskResponse:
    """درجة خطر الأصل محسوبة من التنبيهات المفتوحة."""
    return await get_asset_risk_service(session, asset_id, principal)


@router.post("/import", response_model=AssetImportResult)
async def import_assets(
    payload: AssetImportRequest,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:write")),
) -> AssetImportResult:
    """استيراد أصول من JSON أو CSV مع تقرير لكل صف."""
    return await import_assets_service(session, payload, principal)


@router.post("", response_model=AssetListItem, status_code=201)
async def create_asset(
    payload: AssetCreate,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:write")),
) -> AssetListItem:
    asset = await create_asset_service(session, payload, principal)
    return await get_asset_item_service(session, asset.id, principal)


@router.patch("/{asset_id}", response_model=AssetListItem)
async def update_asset(
    asset_id: UUID,
    payload: AssetUpdate,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:write")),
) -> AssetListItem:
    asset = await update_asset_service(session, asset_id, payload, principal)
    return await get_asset_item_service(session, asset.id, principal)


@router.delete("/{asset_id}", status_code=204)
async def delete_asset(
    asset_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    principal: Principal = Depends(require_permission("assets:write")),
) -> None:
    await delete_asset_service(session, asset_id, principal)
