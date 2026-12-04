"""محرك القواعد وتوليد التنبيه الأوّلي.

المسؤولية: قياس كل حدث موحّد على مجموعة قواعد كشف، وعند التطابق يُنشئ
تنبيهًا في `alerts_state` (PostgreSQL) ويُفهرس في `soc-alerts-*`.

التنبيه الأوّلي = ناتج مطابقة قاعدة مباشرة على حدث واحد أو نافذة تكرار —
بلا ربط مصادر ولا استنتاج (تلك مسؤولية المشروعين 2 و3).
"""

from __future__ import annotations

from typing import Any

from app.core.logging import get_logger

logger = get_logger(__name__)

# ─── قاعدة تعريفية داخل الرمز (تُقرأ من `rules/*.json` مستقبلاً) ──────
# أبقيها قابلة للتوسعة: كل قاعدة تحمل شرط مطابقة (بحث بالحقول النصية/الخ).
DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "id": "100008",
        "name": "DNS Resolution Failure",
        "level": 7,
        "severity": "medium",
        "match": {"event.action": ["dns_resolution_failed"]},
        "dedup_window_sec": 3600,
        "title": "فشل تحليل DNS",
        "description": "فشل حل اسم نطاق أو فشل استجابة DNS.",
    },
    {
        "id": "100009",
        "name": "DHCP Assignment Failure",
        "level": 8,
        "severity": "high",
        "match": {"event.action": ["dhcp_assignment_failed"]},
        "dedup_window_sec": 3600,
        "title": "فشل تخصيص عنوان DHCP",
        "description": "تم رفض تخصيص DHCP أو وصل DECLINE أو NAK.",
    },
    {
        "id": "100010",
        "name": "VPN Authentication Failure",
        "level": 9,
        "severity": "high",
        "match": {"event.action": ["vpn_session_failed"]},
        "dedup_window_sec": 3600,
        "title": "فشل جلسة VPN",
        "description": "تم رفض مصادقة VPN أو انقطع الجلسة بصورة غير طبيعية.",
    },
    {
        "id": "100001",
        "name": "Brute Force SSH — تكرار فشل دخول",
        "level": 8,
        "severity": "high",
        "mitre": {"tactic": ["Credential Access"], "technique": ["T1110"]},
        "match": {
            "event.action": ["authentication_failure"],
            "source": ["sshd"],
        },
        "dedup_window_sec": 3600,
        "title": "محاولة تخمين كلمة سر SSH",
        "description": "فشل متكرر في تسجيل الدخول عبر SSH من مصدر واحد.",
    },
    {
        "id": "100002",
        "name": "Brute Force Logon — Windows",
        "level": 8,
        "severity": "high",
        "mitre": {"tactic": ["Credential Access"], "technique": ["T1110"]},
        "match": {
            "event.action": ["authentication_failure"],
            "source_type": ["windows"],
        },
        "dedup_window_sec": 3600,
        "title": "محاولة تخمين كلمة سر Windows",
        "description": "فشل متكرر في تسجيل الدخول عبر Windows.",
    },
    {
        "id": "100003",
        "name": "Firewall Deny — حجب متكرر",
        "level": 7,
        "severity": "medium",
        "match": {
            "event.action": ["firewall_deny", "firewall_rule"],
        },
        "dedup_window_sec": 3600,
        "title": "رفض جدار الحماية",
        "description": "حجب متكرر من جدار الحماية لاتصال ما.",
    },
    {
        "id": "100004",
        "name": "SQL Injection — محاولة",
        "level": 10,
        "severity": "critical",
        "mitre": {"tactic": ["Initial Access"], "technique": ["T1190"]},
        "match": {
            "event.action": ["sqli_attempt", "http_sqli_attempt"],
        },
        "dedup_window_sec": 3600,
        "title": "محاولة حقن SQL",
        "description": "محاولة حقن SQL في طلب ويب.",
    },
    {
        "id": "100005",
        "name": "XSS — محاولة",
        "level": 9,
        "severity": "high",
        "mitre": {"tactic": ["Initial Access"], "technique": ["T1189"]},
        "match": {
            "event.action": ["xss_attempt", "http_xss_attempt"],
        },
        "dedup_window_sec": 3600,
        "title": "محاولة تنفيذ سكربتات (XSS)",
        "description": "محاولة إدخال سكربت عبر طلب ويب.",
    },
    {
        "id": "100006",
        "name": "Privilege Grant — قاعدة بيانات",
        "level": 10,
        "severity": "critical",
        "mitre": {"tactic": ["Privilege Escalation"], "technique": ["T1548"]},
        "match": {
            "event.action": ["privilege_grant"],
        },
        "dedup_window_sec": 3600,
        "title": "منح صلاحيات مرتفعة",
        "description": "منح صلاحيات مرتفعة في قاعدة بيانات.",
    },
    {
        "id": "100007",
        "name": "DB Auth Failure — تكرار",
        "level": 8,
        "severity": "high",
        "mitre": {"tactic": ["Credential Access"], "technique": ["T1110"]},
        "match": {
            "event.action": ["authentication_failure"],
            "source_type": ["database"],
        },
        "dedup_window_sec": 3600,
        "title": "فشل دخول قاعدة بيانات",
        "description": "فشل متكرر في تسجيل الدخول إلى قاعدة البيانات.",
    },
]


def _get_nested(doc: dict[str, Any], path: str) -> Any:
    """قراءة مسار منقوط من الحدث الموحّد."""
    cur = doc
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _matches_rule(event: dict[str, Any], rule: dict[str, Any]) -> bool:
    """هل يطابق الحدث شروط القاعدة؟ شروط match كلها منطق AND."""

    match = rule.get("match", {})
    for field, expected in match.items():
        value = _get_nested(event, field)
        if isinstance(expected, list):
            # أعطى قوائم — نطابق أي قيمة
            if isinstance(value, list):
                if not set(value) & set(expected):
                    return False
            elif value not in expected:
                return False
        else:
            if isinstance(value, str):
                if value != expected:
                    return False
            else:
                if value != expected:
                    return False
    return True


def _compute_risk_score(level: int, severity: str) -> int:
    """درجة خطر بسيطة من مستوى القاعدة — clamp إلى 0-100."""
    base = min(level, 15) / 15  # 0..1
    sev_weight = {
        "critical": 1.0,
        "high": 0.8,
        "medium": 0.6,
        "low": 0.4,
        "informational": 0.2,
    }.get(severity, 0.5)
    return max(0, min(100, round(base * sev_weight * 100)))


def evaluate_rules(event: dict[str, Any]) -> list[dict[str, Any]]:
    """يقيّم حدثاً موحّداً على كل القواعد ويعيد المطابقات.

    يُعيد قائمة قواعد مطابقة كاملة (قواعد كائنات). عند التطابق الذي يهمنا
    في خط الأنابيب نأخذ الأعلى مستوى.
    """
    matches: list[dict[str, Any]] = []
    for rule in DEFAULT_RULES:
        if _matches_rule(event, rule):
            matches.append(rule)
    return matches
