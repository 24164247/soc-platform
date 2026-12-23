"""Generate a live coverage report proving every required source family is collected.

Usage (from the repository root, with the backend virtualenv):

    backend\\.venv\\Scripts\\python.exe scripts\\source_coverage_report.py

Writes reports/seven-sources-proof.md and reports/seven-sources-proof.html
from the running platform's PostgreSQL database.
"""

from __future__ import annotations

import argparse
import asyncio
import html
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from sqlalchemy import and_, case, func, select  # noqa: E402

from app.db.models.alerts import AlertState  # noqa: E402
from app.db.models.events import NormalizedEvent, RawEvent  # noqa: E402
from app.db.session import dispose_engine, get_session_factory  # noqa: E402

SOURCE_LABELS: dict[str, str] = {
    "windows": "Windows Event Logs",
    "linux": "Linux Syslog / auditd",
    "firewall": "Firewall logs",
    "web_server": "Web server logs",
    "dns": "DNS logs",
    "dhcp": "DHCP logs",
    "vpn": "VPN logs",
    "network_device": "Network devices (Syslog)",
    "application": "Application logs",
}
REQUIRED_SOURCES = [
    "windows",
    "linux",
    "firewall",
    "web_server",
    "dns",
    "dhcp",
    "vpn",
]
EXTRA_SOURCES = ["network_device", "application"]
ALL_SOURCES = REQUIRED_SOURCES + EXTRA_SOURCES
PREFERRED_ACTIONS: dict[str, str] = {
    "linux": "authentication_failure",
    "firewall": "firewall_rule",
    "web_server": "sqli_attempt",
    "dns": "dns_resolution_failed",
    "dhcp": "dhcp_assignment_failed",
    "vpn": "vpn_session_failed",
    "application": "rate_limit",
}


def _fmt_ts(value: datetime | None) -> str:
    if value is None:
        return "—"
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _short(text: str | None, limit: int = 110) -> str:
    if not text:
        return "—"
    collapsed = " ".join(text.split())
    return collapsed if len(collapsed) <= limit else collapsed[: limit - 1] + "…"


async def gather() -> dict:
    now = datetime.now(UTC)
    cutoff = now - timedelta(hours=24)
    data: dict = {"generated_at": now, "sources": {}, "alerts": {}}

    async with get_session_factory()() as session:
        totals = dict(
            (
                await session.execute(
                    select(NormalizedEvent.source_type, func.count()).group_by(
                        NormalizedEvent.source_type
                    )
                )
            ).all()
        )
        recent = dict(
            (
                await session.execute(
                    select(NormalizedEvent.source_type, func.count())
                    .where(NormalizedEvent.event_timestamp >= cutoff)
                    .group_by(NormalizedEvent.source_type)
                )
            ).all()
        )
        latest_timestamps = dict(
            (
                await session.execute(
                    select(
                        NormalizedEvent.source_type,
                        func.max(NormalizedEvent.event_timestamp),
                    ).group_by(NormalizedEvent.source_type)
                )
            ).all()
        )
        raw_totals = dict(
            (
                await session.execute(
                    select(NormalizedEvent.source_type, func.count(func.distinct(RawEvent.raw_id)))
                    .join(RawEvent, NormalizedEvent.raw_ref == RawEvent.raw_id)
                    .group_by(NormalizedEvent.source_type)
                )
            ).all()
        )

        for source in ALL_SOURCES:
            specific_action = and_(
                NormalizedEvent.event_action.is_not(None),
                NormalizedEvent.event_action != source,
            )
            ordering = []
            preferred = PREFERRED_ACTIONS.get(source)
            if preferred:
                ordering.append(
                    case((NormalizedEvent.event_action == preferred, 0), else_=1)
                )
            ordering.append(specific_action.desc())
            if source == "windows":
                ordering.append(
                    case(
                        (NormalizedEvent.source_name == "Security", 0),
                        (NormalizedEvent.source_name.ilike("Microsoft-Windows-Sysmon%"), 1),
                        else_=2,
                    )
                )
            if source in {"dns", "dhcp", "vpn"}:
                ordering.append(NormalizedEvent.source_name.ilike(f"%{source}%").desc())
            ordering.append(NormalizedEvent.event_timestamp.desc())
            samples = (
                await session.scalars(
                    select(NormalizedEvent)
                    .where(NormalizedEvent.source_type == source)
                    .order_by(*ordering)
                    .limit(3)
                )
            ).all()
            data["sources"][source] = {
                "total": int(totals.get(source, 0)),
                "recent": int(recent.get(source, 0)),
                "raw_total": int(raw_totals.get(source, 0)),
                "latest_at": latest_timestamps.get(source),
                "samples": [
                    {
                        "event_id": item.event_id,
                        "timestamp": item.event_timestamp,
                        "source_name": item.source_name,
                        "hostname": item.hostname,
                        "source_ip": item.source_ip,
                        "category": item.event_category,
                        "action": item.event_action,
                        "outcome": item.event_outcome,
                        "severity": item.severity,
                        "severity_label": item.severity_label,
                        "quality": item.quality_status,
                        "parser": item.parser_name,
                        "message": item.raw_message,
                        "rule_id": item.rule_id,
                    }
                    for item in samples
                ],
            }

        alert_rows = (
            await session.execute(
                select(
                    AlertState.rule_id,
                    AlertState.title,
                    AlertState.severity,
                    AlertState.rule_level,
                    AlertState.status,
                    AlertState.last_seen,
                    NormalizedEvent.source_type,
                )
                .join(NormalizedEvent, AlertState.event_id == NormalizedEvent.event_id)
                .order_by(AlertState.last_seen.desc())
                .limit(200)
            )
        ).all()
        for rule_id, title, severity, level, status, last_seen, source in alert_rows:
            bucket = data["alerts"].setdefault(source, [])
            if len(bucket) < 2:
                bucket.append(
                    {
                        "rule_id": rule_id,
                        "title": title,
                        "severity": severity,
                        "level": level,
                        "status": status,
                        "last_seen": last_seen,
                    }
                )

    await dispose_engine()
    return data


def render_markdown(data: dict) -> str:
    lines: list[str] = []
    generated = _fmt_ts(data["generated_at"])
    lines.append("# إثبات حيّ: جمع الأحداث من المصادر السبعة")
    lines.append("")
    lines.append(f"**وقت التوليد:** {generated}")
    lines.append("")
    lines.append("> تقرير مُولَّد مباشرة من قاعدة بيانات المنصة العاملة (`normalized_events` و`raw_events`).")
    lines.append("")

    total_events = sum(item["total"] for item in data["sources"].values())
    total_raw = sum(item["raw_total"] for item in data["sources"].values())
    total_recent = sum(item["recent"] for item in data["sources"].values())
    covered = [s for s in REQUIRED_SOURCES if data["sources"][s]["total"] > 0]
    lines.append("## الملخّص")
    lines.append("")
    lines.append(f"- المصادر السبعة المطلوبة: **{len(covered)}/7** مصدراً لها أحداث موحّدة.")
    lines.append(f"- إجمالي الأحداث الموحّدة: **{total_events:,}** — وآخر 24 ساعة: **{total_recent:,}**.")
    lines.append(f"- إجمالي السجلات الخام المحفوظة: **{total_raw:,}**.")
    lines.append("")

    lines.append("## جدول التغطية")
    lines.append("")
    lines.append(
        "| المصدر | النوع | أحداث موحّدة | آخر 24 ساعة | سجلات خام | آخر حدث | نوع الحدث | الخطورة | المضيف |"
    )
    lines.append("|---|---|---:|---:|---:|---|---|---|---|")
    for source in ALL_SOURCES:
        item = data["sources"][source]
        latest = item["samples"][0] if item["samples"] else None
        kind = "مطلوب" if source in REQUIRED_SOURCES else "إضافي"
        event_type = "—"
        if latest:
            event_type = latest["action"] or latest["category"] or "—"
            if latest["outcome"]:
                event_type = f"{event_type} / {latest['outcome']}"
        severity = "—"
        if latest:
            severity = f"{latest['severity_label'] or '—'} ({latest['severity']})"
        lines.append(
            f"| {SOURCE_LABELS[source]} | {kind} | {item['total']:,} | {item['recent']:,} | "
            f"{item['raw_total']:,} | {_fmt_ts(item['latest_at'])} | {event_type} | "
            f"{severity} | {latest['hostname'] if latest else '—'} |"
        )
    lines.append("")

    lines.append("## عيّنات فعلية لكل مصدر")
    lines.append("")
    for source in ALL_SOURCES:
        item = data["sources"][source]
        lines.append(f"### {SOURCE_LABELS[source]} (`{source}`)")
        lines.append("")
        if not item["samples"]:
            lines.append("لا توجد أحداث لهذا المصدر بعد.")
            lines.append("")
            continue
        for sample in item["samples"]:
            lines.append(
                f"- `{sample['event_id']}` — {_fmt_ts(sample['timestamp'])} — "
                f"نوع: `{sample['action'] or sample['category'] or '—'}` — "
                f"نتيجة: `{sample['outcome'] or '—'}` — خطورة: `{sample['severity_label']}` ({sample['severity']})"
            )
            lines.append(f"  - المضيف: `{sample['hostname'] or '—'}` — المصدر: `{sample['source_name'] or '—'}` — IP: `{sample['source_ip'] or '—'}`")
            lines.append(f"  - الجودة: `{sample['quality']}` — المُحلِّل: `{sample['parser'] or '—'}` — القاعدة: `{sample['rule_id'] or '—'}`")
            lines.append(f"  - الرسالة: `{_short(sample['message'], 180)}`")
        lines.append("")

    lines.append("## تغطية التنبيهات")
    lines.append("")
    lines.append("| المصدر | القاعدة | التنبيه | الشدة | المستوى | الحالة | آخر ظهور |")
    lines.append("|---|---|---|---|---|---|---|")
    for source in ALL_SOURCES:
        for alert in data["alerts"].get(source, []):
            lines.append(
                f"| {SOURCE_LABELS[source]} | `{alert['rule_id']}` | {alert['title']} | "
                f"{alert['severity']} | {alert['level']} | {alert['status']} | {_fmt_ts(alert['last_seen'])} |"
            )
    if not any(data["alerts"].values()):
        lines.append("| — | — | لا توجد تنبيهات مرتبطة بأحداث بعد | — | — | — | — |")
    lines.append("")
    return "\n".join(lines)


def render_html(data: dict) -> str:
    generated = _fmt_ts(data["generated_at"])
    total_events = sum(item["total"] for item in data["sources"].values())
    total_recent = sum(item["recent"] for item in data["sources"].values())
    total_raw = sum(item["raw_total"] for item in data["sources"].values())
    covered = [s for s in REQUIRED_SOURCES if data["sources"][s]["total"] > 0]

    def esc(value: object) -> str:
        return html.escape("" if value is None else str(value))

    rows = []
    for source in ALL_SOURCES:
        item = data["sources"][source]
        latest = item["samples"][0] if item["samples"] else None
        kind = "مطلوب" if source in REQUIRED_SOURCES else "إضافي"
        event_type = "—"
        if latest:
            event_type = latest["action"] or latest["category"] or "—"
            if latest["outcome"]:
                event_type = f"{event_type} / {latest['outcome']}"
        severity = "—"
        if latest:
            severity = f"{latest['severity_label'] or '—'} ({latest['severity']})"
        rows.append(
            "<tr>"
            f"<td>{esc(SOURCE_LABELS[source])}</td>"
            f"<td>{kind}</td>"
            f"<td class='num'>{item['total']:,}</td>"
            f"<td class='num'>{item['recent']:,}</td>"
            f"<td class='num'>{item['raw_total']:,}</td>"
            f"<td>{esc(_fmt_ts(item['latest_at']))}</td>"
            f"<td>{esc(event_type)}</td>"
            f"<td>{esc(severity)}</td>"
            f"<td>{esc(latest['hostname'] if latest else '—')}</td>"
            "</tr>"
        )

    sample_blocks = []
    for source in ALL_SOURCES:
        item = data["sources"][source]
        cards = []
        for sample in item["samples"]:
            cards.append(
                "<div class='sample'>"
                f"<div class='sample-head'>{esc(sample['event_id'])} — {esc(_fmt_ts(sample['timestamp']))}</div>"
                f"<div>نوع الحدث: <b>{esc(sample['action'] or sample['category'] or '—')}</b>"
                f" — النتيجة: <b>{esc(sample['outcome'] or '—')}</b>"
                f" — الخطورة: <b>{esc(sample['severity_label'])}</b> ({esc(sample['severity'])})</div>"
                f"<div>المضيف: {esc(sample['hostname'] or '—')} — المصدر: {esc(sample['source_name'] or '—')} — IP: {esc(sample['source_ip'] or '—')}</div>"
                f"<div>الجودة: {esc(sample['quality'])} — المُحلِّل: {esc(sample['parser'] or '—')} — القاعدة: {esc(sample['rule_id'] or '—')}</div>"
                f"<pre>{esc(_short(sample['message'], 260))}</pre>"
                "</div>"
            )
        if not cards:
            cards.append("<div class='sample'>لا توجد أحداث لهذا المصدر بعد.</div>")
        sample_blocks.append(
            f"<section><h3>{esc(SOURCE_LABELS[source])} <span class='code'>({esc(source)})</span></h3>{''.join(cards)}</section>"
        )

    alert_rows = []
    for source in ALL_SOURCES:
        for alert in data["alerts"].get(source, []):
            alert_rows.append(
                "<tr>"
                f"<td>{esc(SOURCE_LABELS[source])}</td>"
                f"<td class='code'>{esc(alert['rule_id'])}</td>"
                f"<td>{esc(alert['title'])}</td>"
                f"<td>{esc(alert['severity'])}</td>"
                f"<td>{esc(alert['level'])}</td>"
                f"<td>{esc(alert['status'])}</td>"
                f"<td>{esc(_fmt_ts(alert['last_seen']))}</td>"
                "</tr>"
            )
    if not alert_rows:
        alert_rows.append("<tr><td colspan='7'>لا توجد تنبيهات مرتبطة بأحداث بعد.</td></tr>")

    return f"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<title>إثبات حيّ: جمع الأحداث من المصادر السبعة</title>
<style>
  body {{ font-family: "Segoe UI", Tahoma, Arial, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; }}
  h1, h2, h3 {{ color: #f8fafc; margin-top: 28px; }}
  h1 {{ margin-top: 0; }}
  .meta {{ color: #94a3b8; margin-bottom: 20px; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin: 18px 0 28px; }}
  .kpi {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; }}
  .kpi .value {{ font-size: 30px; font-weight: 700; color: #38bdf8; }}
  .kpi .label {{ color: #94a3b8; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; background: #111827; border-radius: 10px; overflow: hidden; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #1f2937; text-align: right; vertical-align: top; font-size: 13px; }}
  th {{ background: #1e293b; color: #cbd5e1; position: sticky; top: 0; }}
  tr:hover td {{ background: #172033; }}
  .num {{ font-variant-numeric: tabular-nums; color: #7dd3fc; }}
  .code {{ font-family: Consolas, monospace; color: #a5b4fc; direction: ltr; display: inline-block; }}
  section {{ background: #0b1220; border: 1px solid #1f2937; border-radius: 10px; padding: 4px 16px 12px; margin: 16px 0; }}
  .sample {{ border-top: 1px solid #1f2937; padding: 12px 0; line-height: 1.8; }}
  .sample-head {{ color: #7dd3fc; font-family: Consolas, monospace; direction: ltr; text-align: left; }}
  pre {{ background: #020617; color: #cbd5e1; padding: 10px; border-radius: 8px; overflow-x: auto; direction: ltr; text-align: left; white-space: pre-wrap; }}
  .ok {{ color: #4ade80; }} .warn {{ color: #fbbf24; }}
</style>
</head>
<body>
<h1>إثبات حيّ: جمع الأحداث من المصادر السبعة</h1>
<div class="meta">وقت التوليد: {esc(generated)} — مولَّد مباشرة من قاعدة بيانات المنصة العاملة.</div>
<div class="grid">
  <div class="kpi"><div class="value">{len(covered)}/7</div><div class="label">المصادر المطلوبة المغطّاة</div></div>
  <div class="kpi"><div class="value">{total_events:,}</div><div class="label">إجمالي الأحداث الموحّدة</div></div>
  <div class="kpi"><div class="value">{total_recent:,}</div><div class="label">أحداث آخر 24 ساعة</div></div>
  <div class="kpi"><div class="value">{total_raw:,}</div><div class="label">سجلات خام محفوظة</div></div>
</div>
<h2>جدول التغطية</h2>
<table>
<thead><tr><th>المصدر</th><th>النوع</th><th>أحداث موحّدة</th><th>آخر 24 ساعة</th><th>سجلات خام</th><th>آخر حدث</th><th>نوع الحدث</th><th>الخطورة</th><th>المضيف</th></tr></thead>
<tbody>{''.join(rows)}</tbody>
</table>
<h2>تغطية التنبيهات</h2>
<table>
<thead><tr><th>المصدر</th><th>القاعدة</th><th>التنبيه</th><th>الشدة</th><th>المستوى</th><th>الحالة</th><th>آخر ظهور</th></tr></thead>
<tbody>{''.join(alert_rows)}</tbody>
</table>
<h2>عيّنات فعلية لكل مصدر</h2>
{''.join(sample_blocks)}
</body>
</html>
"""


async def main() -> int:
    parser = argparse.ArgumentParser(description="Generate seven-source live coverage proof")
    parser.add_argument("--out-dir", default=str(REPO_ROOT / "reports"))
    args = parser.parse_args()

    data = await gather()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "seven-sources-proof.md").write_text(render_markdown(data), encoding="utf-8")
    (out_dir / "seven-sources-proof.html").write_text(render_html(data), encoding="utf-8")

    for source in ALL_SOURCES:
        item = data["sources"][source]
        latest = item["samples"][0] if item["samples"] else None
        event_type = latest["action"] if latest else "—"
        print(
            f"{source:<15} total={item['total']:<7} raw={item['raw_total']:<7} "
            f"24h={item['recent']:<6} type={event_type} host={latest['hostname'] if latest else '—'}"
        )
    print(f"wrote {out_dir / 'seven-sources-proof.md'}")
    print(f"wrote {out_dir / 'seven-sources-proof.html'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
