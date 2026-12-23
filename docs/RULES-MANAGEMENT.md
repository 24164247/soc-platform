# إدارة قواعد الكشف (Rules Management)

صفحة **«قواعد الكشف»** في الواجهة (`/rules`) تتيح إدارة القواعد التي يُقيّم بها محرك
`backend/app/modules/rules/` الأحداث الموحّدة ويصدر منها التنبيه الأولي.

## الصلاحيات
- `rules:read`: عرض القواعد، اختبارها على آخر الأحداث، معاينة الشروط.
- `rules:write`: إنشاء/تعديل/تعطيل/حذف القواعد المخصصة وإعادة ضبط القواعد المدمجة.
- الأدوار: `SuperAdmin` و`SOC_Admin` يملكان `rules:write`، و`SOC_Analyst_L1/L2` و`ReadOnly` يملكون `rules:read`.

## واجهات API
| الطريقة | المسار | الصلاحية | الوظيفة |
|---|---|---|---|
| GET | `/api/v1/rules` | rules:read | قائمة مع فلاتر: `search`, `enabled`, `severity`, `source`, `builtin`, `page`, `page_size` |
| GET | `/api/v1/rules/{rule_id}` | rules:read | تفاصيل قاعدة مع إحصاءات التنبيهات وFP |
| POST | `/api/v1/rules` | rules:write | إنشاء قاعدة مخصصة (يُولَّد معرّف ≥ 200000) |
| PATCH | `/api/v1/rules/{rule_id}` | rules:write | تعديل جزئي (تفعيل/تعطيل، عتبة، خطورة، شروط…) |
| DELETE | `/api/v1/rules/{rule_id}` | rules:write | حذف قاعدة مخصصة (المدمجة تُعطَّل ولا تُحذف) |
| POST | `/api/v1/rules/{rule_id}/reset` | rules:write | إعادة قاعدة مدمجة إلى إعدادها الافتراضي |
| POST | `/api/v1/rules/{rule_id}/test` | rules:read | اختبار القاعدة على الأحداث الموحّدة الحديثة |
| POST | `/api/v1/rules/preview` | rules:read | اختبار شروط غير محفوظة قبل إنشاء القاعدة |

## شروط المطابقة (`match`)
- كائن JSON: `{ "field.path": ["value1", "value2"] }`.
- الحقول تُقرأ من الحدث الموحّد ECS/المخصص، مثل:
  `event.action`, `collector.source_type`, `source.ip`, `destination.ip`,
  `host.hostname`, `user.name`, `rule.id`, `dns.question.name`,
  `http.response.status_code`, `tls.server_name`, `observer.product`.
- كل الحقول مرتبطة بمنطق **AND**، والقيم المتعددة داخل الحقل الواحد بمنطق **OR**.
- لا تسمح الواجهة بقيم فارغة أو أسماء حقول غير صالحة؛ نفس التحقق يُطبَّق على الخادم (422).

## العتبة وإزالة التكرار
- `threshold`: عدد مرات المطابقة المطلوبة قبل إنشاء التنبيه.
- `window_sec`: النافذة الزمنية (ثوانٍ) التي تُحسب فيها العتبة (Redis).
- `dedup_window_sec`: نافذة دمج التنبيهات المفتوحة المتشابهة (`rule_id|source_ip|host`).
- `level`: 1–15، ويمكن تخصيص `severity_override` (`info|low|medium|high|critical`).

## محرك التنبيه
- المحرك يقرأ القواعد المفعّلة من جدول `rules` (مصدر `custom`: المدمجة والمخصصة).
- إذا كان الجدول فارغًا (بيئة بلا ترحيل/بذور) يرجع إلى `DEFAULT_RULES` كاحتياط.
- قواعد Wazuh الديناميكية (من `rule.source_engine = wazuh` ومستواها ≥ الحد) تبقى تعمل كما هي.
- التنبيهات تُحفظ في `alerts_state` وتُفهرس في `soc-alerts-*`، مع الإحصاءات في صفحة القواعد.

## الاختبار السريع
1. افتح `/rules` واضغط **+ قاعدة كشف جديدة**.
2. أضف شرطًا مثل `event.action` = `authentication_failure` و`collector.source_type` = `linux, network_device`، ثم اضغط **اختبار على آخر 24 ساعة**.
3. احفظ القاعدة، ثم استخدم **عرض واختبار** لرؤية الأحداث المطابقة، وبدّل مفتاح **مفعّلة/معطّلة**.
4. القواعد المدمجة قابلة للتعديل والتعطيل وإعادة الضبط، ولا يمكن حذفها.
