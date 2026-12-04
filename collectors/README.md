# collectors — التجميع

المكوّنات التي **تقرأ** السجلات من المصادر وتُوصِلها إلى المنصة بلا تغيير
محتواها. لا فك ترميز هنا، ولا تطبيع، ولا تصنيف ذكي — جمع فقط.

## المبدأ: لا تُعِد كتابة ما هو جاهز ومُختبَر

| المصدر | المُجمِّع | لماذا |
|---|---|---|
| Windows | Wazuh Agent → Wazuh Manager archive → SIME API pipeline | يمرر الأرشيف JSON الخام إلى PostgreSQL والتطبيع؛ راقب حجم الأرشيف |
| Linux | Wazuh Agent أو rsyslog → Syslog-ng | Syslog-ng متاح؛ رسائل Syslog لا تدخل PostgreSQL/أحداث SIME بعد |
| أجهزة الشبكة | Syslog-ng | استقبال UDP 514 وTCP 601 متاح |
| جدران الحماية | Syslog-ng | استقبال Syslog متاح؛ التصنيف الحالي لا يميز Firewall عن جهاز الشبكة |
| Web Server | Filebeat محلي على المصدر (مطلوب إعداده) | لا يوجد حالياً Beats input مركزي |
| التطبيقات | Filebeat محلي على المصدر (مطلوب إعداده) | JSON يحتاج مساراً محلياً ووسم مصدر صحيحاً |
| قواعد البيانات | Filebeat محلي على المصدر (مطلوب إعداده) | فعّل سجلات التدقيق على خادم قاعدة البيانات أولاً |
| Wazuh archive | API يقرأ `archives.json` من volume مشترك | يتطلب `logall_json=yes`؛ ملفات `alerts.json` ليست مصدر الإدخال |

## المحتوى

```
collectors/
├── syslog-ng/
│   ├── syslog-ng.conf        ★ الإعداد الرئيسي — يستقبل ويوجّه
│   └── conf.d/               ملفات إضافية لكل مصدر
├── filebeat/
│   └── filebeat.yml          ★ شحن السجلات الخام إلى Elasticsearch
├── windows/
│   └── collect-windows-eventlogs.ps1
├── winlogbeat/
│   └── winlogbeat.yml        بديل لوكيل Windows عند الحاجة
└── wazuh-agent/
    └── agent-groups/         إعدادات لكل مجموعة عملاء (windows/linux/web)
```

## قرارات مُثبَّتة

| القرار | المبرَّر |
|---|---|
| Syslog-ng لا rsyslog | أداء أعلى، توجيه بنيوي، دعم TLS أصلي، معالجة أنماط أغنى |
| Filebeat مباشرة إلى Elasticsearch (بلا Logstash) | Logstash يحتاج JVM بـ ~1GB ولا يضيف قيمة هنا. يُضاف فقط إن ظهرت حاجة تجهيز لا يغطيها مُطبِّعنا |
| لا تصنيف لنوع المصدر في طبقة الجمع | الجهاز لا يعلن نوعه في Syslog. التصنيف ينتمي لطبقة التطبيع بمطابقة عنوان المصدر مع مخزون الأصول |
| تخزين مؤقت للملفات في volume مشترك | لا فقدان سجلات عند توقّف Filebeat |
| `max_retries: -1` في Filebeat | لا إسقاط أحداث عند تعطّل Elasticsearch مؤقتاً — شرط أساسي لمنصة مراجعة |

## الحالة

| المكوّن | الحالة |
|---|---|
| `syslog-ng.conf` | ✅ يستقبل 514/UDP و601/TCP ويكتب ملفات منظّمة |
| `filebeat.yml` | ⚠️ يقرأ Syslog ويشحنه إلى `soc-raw-*`؛ يوسم كل الرسائل `network_device` حالياً |
| Wazuh Agent | ✅ `archives.json` يدخل خط السجلات الخام والتطبيع في SIME |
| Web/Application/Database | ⏳ لا يوجد استقبال Beats مركزي أو ربط مصادر مكتمل |
| قناة TLS (6514) | ⏳ معطَّلة حتى تُولَّد الشهادات |

## مُجمِّع سجلات Windows

`windows/collect-windows-eventlogs.ps1` مُرسِل اختياري يعمل على مضيف Windows
(وليس داخل Docker)، ويقرأ قنوات `Security` و`System` و`Application`، ويُرسل
أحداث JSON على دفعات إلى `POST /api/v1/ingest/raw/batch` مع
`source_type=windows` و`collector_type=api_push` و`original_format=json`.

يتطلّب جلسة PowerShell مرتفعة الصلاحيات لقراءة سجل Security. يستخدم تدفق
المصادقة الحالي `/auth/login` ثم `/auth/refresh` ورمز Bearer دوّار؛ اطلب حساباً
مخوّلاً بصلاحية `events:write`. يُطلب `PSCredential` تفاعلياً افتراضياً؛ لا
يحفظ السكربت الاعتمادات أو الرموز في ملف الحالة. مرّر عنوان API (متضمناً
`/api/v1`) عبر `SOC_API_BASE_URL` أو `-ApiBaseUrl`. يتطلب الاتصال البعيد HTTPS
وشهادة يثق بها Windows؛ HTTP مقبول فقط لـ loopback في التطوير.

مثال من نافذة PowerShell مرتفعة:

```powershell
$env:SOC_API_BASE_URL = 'https://soc.example.invalid/api/v1'
.\collectors\windows\collect-windows-eventlogs.ps1
```

يبدأ التشغيل الأول افتراضياً من أحداث آخر 24 ساعة؛ يمكن ضبط ذلك عبر
`-InitialLookbackHours`. تحفظ معرّفات السجلات لكل قناة في
`%LOCALAPPDATA%\SocPlatform`. التسليم «مرة واحدة على الأقل»: قد تعاد دفعة إذا
توقف السكربت بعد حفظها في API وقبل حفظ المؤشر. يعيد المحاولة للأخطاء العابرة
بتأخير أسي محدود، ويتوقف عند خطأ عميل دائم دون تقديم المؤشر. أوقفه بـ Ctrl+C.

لا يُعدّ هذا السكربت إعداداً لـ Windows Event Forwarding (WEF)؛ إعداد سياسة WEF
والاشتراكات مهمة مستقلة لإدارة Windows.
