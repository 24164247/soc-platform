"""منطق إدارة التنبيهات الأوّلية — Phase 6 / UC-04.

━━━ قواعد دورة حياة التنبيه ━━━

الحالة          ← مغلق/إيجابي كاذب: لا تُفعل
الإقرار         ← من يملك الصلاحية يُقرّ
الإسناد         ← تعيين لمحلل معيّن
الإغلاق         ← برقم سبب مُعدَد + سبب حر (إيجابي كاذب أو حقيقي)

**لا حذف** — التنبيه جزء من سجل أمني لا يُمسح.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.constants import AlertStatus, ClosureReason, Confidence, FpLabel
from app.core.dependencies import Principal
from app.core.exceptions import NotFoundError
from app.db.models import AlertNote, AlertState, FpFeedback
from app.db.models.assets import AssetGroupMember

# ─── queue query helpers ───────────────────────────────────────────

def _open_queue_filter() -> Any:
    return AlertState.status.in_([
        AlertStatus.NEW.value,
        AlertStatus.ACKNOWLEDGED.value,
        AlertStatus.IN_PROGRESS.value,
    ])


def _scope_filter(principal: Principal | None) -> Any:
    """شرط نطاق البيانات — ``None`` يعني بلا قيد، والمجموعة الفارغة لا ترى شيئاً."""
    if principal is None or principal.is_unrestricted:
        return None
    groups = principal.data_scope_group_ids or frozenset()
    if not groups:
        return AlertState.alert_id == "__no_visible_scope__"
    return AlertState.asset_id.in_(
        select(AssetGroupMember.asset_id).where(
            AssetGroupMember.asset_group_id.in_(groups)
        )
    )


# ─── service layer ─────────────────────────────────────────────────

async def get_alert_queue_service(
    session: AsyncSession,
    status: str | None = None,
    severity: str | None = None,
    assignee_id: str | None = None,
    rule_id: str | None = None,
    page: int = 1,
    page_size: int = 50,
    principal: Principal | None = None,
) -> dict[str, Any]:
    """يسترجع طابور التنبيهات المفتوحة ضمن نطاق بيانات الدور."""
    query = select(AlertState)
    filters = []

    if status:
        filters.append(AlertState.status == status)
    else:
        filters.append(_open_queue_filter())

    if severity:
        filters.append(AlertState.severity == severity)
    if assignee_id:
        filters.append(AlertState.assignee_id == uuid.UUID(assignee_id))
    if rule_id:
        filters.append(AlertState.rule_id == rule_id)
    scope = _scope_filter(principal)
    if scope is not None:
        filters.append(scope)

    if filters:
        query = query.where(and_(*filters))

    # total count
    count_q = select(func.count()).select_from(AlertState)
    if filters:
        count_q = count_q.where(and_(*filters))
    total = (await session.execute(count_q)).scalar_one()

    # paginated results
    query = query.order_by(AlertState.risk_score.desc(), AlertState.last_seen.desc())
    query = query.offset((page - 1) * page_size).limit(page_size)
    rows = (await session.execute(query)).scalars().all()

    return {
        "items": [_alert_to_dict(a) for a in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


async def get_alert_detail_service(
    session: AsyncSession,
    alert_id: str,
    principal: Principal | None = None,
) -> AlertState | None:
    """يسترجع تنبيهاً واحداً بالـ alert_id ضمن نطاق الدور."""
    q = select(AlertState).where(AlertState.alert_id == alert_id)
    scope = _scope_filter(principal)
    if scope is not None:
        q = q.where(scope)
    return (await session.execute(q)).scalars().first()


async def stats_alerts_service(
    session: AsyncSession,
    principal: Principal | None = None,
) -> dict[str, Any]:
    """إحصائيات سريعة للتنبيهات ضمن نطاق الدور."""
    scope = _scope_filter(principal)
    total_q = select(func.count()).select_from(AlertState)
    open_q = select(func.count()).select_from(AlertState).where(_open_queue_filter())
    new_q = select(func.count()).select_from(AlertState).where(
        AlertState.status == AlertStatus.NEW.value
    )
    if scope is not None:
        total_q = total_q.where(scope)
        open_q = open_q.where(scope)
        new_q = new_q.where(scope)
    total = (await session.execute(total_q)).scalar_one()
    open_count = (await session.execute(open_q)).scalar_one()
    new_count = (await session.execute(new_q)).scalar_one()

    # by severity
    sev_q = (
        select(AlertState.severity, func.count())
        .group_by(AlertState.severity)
    )
    if scope is not None:
        sev_q = sev_q.where(scope)
    by_severity = {r[0]: r[1] for r in (await session.execute(sev_q)).all()}

    # by status
    status_q = (
        select(AlertState.status, func.count())
        .group_by(AlertState.status)
    )
    if scope is not None:
        status_q = status_q.where(scope)
    by_status = {r[0]: r[1] for r in (await session.execute(status_q)).all()}

    return {
        "total": total,
        "open": open_count,
        "new": new_count,
        "by_severity": by_severity,
        "by_status": by_status,
    }


async def update_alert_status_service(
    session: AsyncSession,
    alert_id: str,
    status: str,
    user_id: uuid.UUID,
    principal: Principal | None = None,
) -> AlertState | None:
    """يعيّن حالة جديدة للتنبيه."""
    alert = await get_alert_detail_service(session, alert_id, principal)
    if not alert:
        return None

    alert.status = status
    await session.flush()
    await session.commit()
    return alert


async def acknowledge_alert_service(
    session: AsyncSession,
    alert_id: str,
    user_id: uuid.UUID,
    comment: str | None = None,
    principal: Principal | None = None,
) -> AlertState | None:
    """يُقرّ المحلل التنبيه."""
    alert = await get_alert_detail_service(session, alert_id, principal)
    if not alert:
        return None

    alert.status = AlertStatus.ACKNOWLEDGED.value
    alert.ack_by = user_id
    alert.ack_at = datetime.now(UTC)
    if comment:
        alert.ack_comment = comment
    await session.flush()
    await session.commit()
    return alert


async def assign_alert_service(
    session: AsyncSession,
    alert_id: str,
    assignee_id: uuid.UUID,
    assigned_by: uuid.UUID,
    principal: Principal | None = None,
) -> AlertState | None:
    """يُسند التنبيه إلى محلل."""
    alert = await get_alert_detail_service(session, alert_id, principal)
    if not alert:
        return None

    alert.assignee_id = assignee_id
    alert.assigned_by = assigned_by
    alert.assigned_at = datetime.now(UTC)
    alert.status = AlertStatus.IN_PROGRESS.value
    await session.flush()
    await session.commit()
    return alert


async def close_alert_service(
    session: AsyncSession,
    alert_id: str,
    user_id: uuid.UUID,
    reason: str,
    comment: str | None = None,
    fp_label: str | None = None,
    principal: Principal | None = None,
) -> AlertState | None:
    """يُغلق التنبيه."""
    alert = await get_alert_detail_service(session, alert_id, principal)
    if not alert:
        return None

    alert.status = AlertStatus.CLOSED.value
    alert.closed_by = user_id
    alert.closed_at = datetime.now(UTC)
    alert.close_reason = reason
    if comment:
        alert.close_comment = comment

    await session.flush()
    await session.commit()
    return alert


async def create_alert_note_service(
    session: AsyncSession,
    alert_id: str,
    user_id: uuid.UUID,
    body: str,
    principal: Principal | None = None,
) -> AlertNote:
    """يُضيف تعليقاً على تنبيه."""
    if await get_alert_detail_service(session, alert_id, principal) is None:
        raise NotFoundError("التنبيه غير موجود")
    note = AlertNote(
        alert_id=alert_id,
        user_id=user_id,
        body=body,
    )
    session.add(note)
    await session.flush()
    await session.commit()
    return note


async def list_alert_notes_service(
    session: AsyncSession,
    alert_id: str,
    principal: Principal | None = None,
) -> list[AlertNote]:
    """يسترجع تعليقات تنبيه ضمن نطاق الدور."""
    if await get_alert_detail_service(session, alert_id, principal) is None:
        return []
    q = (
        select(AlertNote)
        .where(AlertNote.alert_id == alert_id)
        .order_by(AlertNote.created_at.asc())
    )
    return list((await session.execute(q)).scalars().all())


# ─── serialization helpers ────────────────────────────────────────

def _alert_to_dict(a: AlertState) -> dict[str, Any]:
    return {
        "alert_id": a.alert_id,
        "event_id": a.event_id,
        "rule_id": a.rule_id,
        "rule_level": a.rule_level,
        "title": a.title,
        "description": a.description,
        "severity": a.severity,
        "severity_score": a.severity_score,
        "risk_score": a.risk_score,
        "confidence": a.confidence,
        "status": a.status,
        "dedup_key": a.dedup_key,
        "occurrence_count": a.occurrence_count,
        "first_seen": a.first_seen.isoformat() if a.first_seen else None,
        "last_seen": a.last_seen.isoformat() if a.last_seen else None,
        "asset_id": str(a.asset_id) if a.asset_id else None,
        "assignee_id": str(a.assignee_id) if a.assignee_id else None,
        "sla_due_at": a.sla_due_at.isoformat() if a.sla_due_at else None,
        "sla_breached": a.sla_breached,
        "tags": a.tags or [],
        "closed_at": a.closed_at.isoformat() if a.closed_at else None,
        "close_reason": a.close_reason,
    }

# ─── False Positive feedback — المهمة 57/59 ───────────────────────
async def mark_false_positive_service(
    session: AsyncSession,
    alert_id: str,
    user_id: uuid.UUID,
    *,
    reason: str,
    confidence: str = "medium",
    comment: str | None = None,
    principal: Principal | None = None,
) -> tuple[AlertState, FpFeedback] | None:
    """يوسم التنبيه كإيجابية كاذبة ويحفظ سمات منظّمة في fp_feedback."""
    alert = await get_alert_detail_service(session, alert_id, principal)
    if not alert:
        return None
    confidence_value = confidence if confidence in {c.value for c in Confidence} else Confidence.MEDIUM.value
    now = datetime.now(UTC)
    alert.status = AlertStatus.CLOSED.value
    alert.closed_by = user_id
    alert.closed_at = now
    alert.close_reason = ClosureReason.FALSE_POSITIVE.value
    if comment:
        alert.close_comment = comment
    features = {
        "rule_id": alert.rule_id,
        "severity": alert.severity,
        "rule_level": alert.rule_level,
        "risk_score": alert.risk_score,
        "occurrence_count": alert.occurrence_count,
        "asset_id": str(alert.asset_id) if alert.asset_id else None,
        "hour_of_day": alert.first_seen.hour if alert.first_seen else None,
    }
    feedback = FpFeedback(
        alert_id=alert.alert_id,
        rule_id=alert.rule_id,
        asset_id=alert.asset_id,
        analyst_id=user_id,
        label=FpLabel.FALSE_POSITIVE.value,
        confidence=confidence_value,
        reason=reason,
        features=features,
    )
    session.add(feedback)
    await session.flush()
    await session.commit()
    return alert, feedback


async def get_rule_fp_rate_service(
    session: AsyncSession,
    rule_id: str,
    *,
    days: int = 30,
) -> dict[str, Any]:
    """معدّل الإيجابيات الكاذبة لقاعدة خلال نافذة زمنية."""
    since = datetime.now(UTC) - timedelta(days=max(1, min(days, 365)))
    total_alerts = (
        await session.execute(
            select(func.count(AlertState.alert_id)).where(
                AlertState.rule_id == rule_id,
                AlertState.first_seen >= since,
            )
        )
    ).scalar() or 0
    fp_count = (
        await session.execute(
            select(func.count(FpFeedback.id)).where(
                FpFeedback.rule_id == rule_id,
                FpFeedback.label == FpLabel.FALSE_POSITIVE.value,
                FpFeedback.created_at >= since,
            )
        )
    ).scalar() or 0
    rate = (fp_count / total_alerts * 100) if total_alerts else 0.0
    return {
        "rule_id": rule_id,
        "days": days,
        "total_alerts": int(total_alerts),
        "false_positives": int(fp_count),
        "fp_rate_percent": round(rate, 2),
    }
