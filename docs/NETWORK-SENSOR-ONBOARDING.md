# ربط مستشعرات الشبكة (Suricata وZeek) بالمنصة

المنصة تدعم الآن عائلتي مصادر جديدتين:

- `suricata`: سجلات **Suricata EVE JSON** (`eve.json`).
- `zeek`: سجلات **Zeek JSON** (`conn`, `dns`, `http`, `tls`, `ssh`, `files`, `notice`, `weird`, ...).

> **مهم:** Zeek وSuricata لا تجمعان سجلات الأجهزة (Windows/Linux/راوترات/جدران) ولن تستبدلا الوكيل أو Syslog.
> هما **مستشعران لحركة الشبكة** يُنشران على SPAN/TAP أو مرآة منفذ، ويضيفان سجلات بروتوكولات الشبكة
> التي لا تستطيع الأجهزة نفسها إرسالها. الأجهزة غير القابلة للوكيل تبقى عبر Syslog.

## 1. مكان تشغيل المستشعر

- جهاز/VM مستقل (Linux) بواجهة إدارة + واجهة مراقبة (SPAN/Mirror) أو TAP.
- NTP متزامن، ومراقبة `drops` في Suricata و`capture_loss.log` في Zeek.
- لا يُشغَّل المستشعر على خادم المنصة نفسه.

## 2. إخراج السجلات

### Suricata
- فعّل EVE JSON (الافتراضي): `eve.json` سطر JSON لكل حدث.
- الأنواع المدعومة في التطبيع: `alert`, `dns`, `http`, `tls`, `flow`, `ssh`, `smb`, `fileinfo`, `anomaly`, `stats`.
- لتقليل الحجم يمكن إرسال `alert` + `dns` + `http` + `tls` + `ssh` + `smb` + `fileinfo` + `anomaly` فقط.

### Zeek
- استخدم مخرجات JSON (`@load policy/tuning/json-logs` أو ما يعادله).
- السجلات المدعومة: `conn`, `dns`, `http`, `tls`/`ssl`, `ssh`, `files`, `smb_files`, `smb_mapping`, `notice`, `weird`, `software`, `intel`.
- إذا كان السجل يحتوي `_path` فسيُستخدم تلقائياً، وإلا يتم استنتاجه من الحقول.

## 3. إرسال السجلات إلى المنصة

كل سطر يجب أن يكون كائن JSON مستقلاً (NDJSON). أرسل عبر:

- `/api/v1/ingest/raw/batch` (دفعة JSON) أو `/api/v1/ingest/raw` (سطر واحد).
- أو عبر SIME Agent: `/api/v1/ingest/agent/batch` بعد Enrollment.

مثال:

```bash
curl -X POST "http://<PLATFORM_HOST>:8000/api/v1/ingest/raw/batch" \
  -H "Authorization: Bearer <handoff-or-events-write-token>" \
  -H "Content-Type: application/json" \
  -d '{
    "source_type": "suricata",
    "original_format": "json",
    "collector_type": "suricata",
    "collector_id": "sensor-01",
    "source_hostname": "sensor-01.soc.local",
    "source_ip": "10.10.99.10",
    "source_name": "Suricata EVE",
    "lines": [
      "{\"timestamp\":\"2026-12-20T10:15:30+0000\",\"event_type\":\"alert\",\"src_ip\":\"192.168.200.150\",\"dest_ip\":10.10.20.5,\"dest_port\":443,\"proto\":\"TCP\",\"alert\":{\"signature_id\":2013028,\"signature\":\"ET POLICY curl User-Agent Outbound\",\"category\":\"Attempted Information Leak\",\"severity\":2}}"
    ]
  }'
```

مثال Zeek: نفس الطلب مع `"source_type": "zeek"` و`"collector_type": "zeek"` و`"lines"` = أسطر JSON من سجلات Zeek.

للاستقبال عبر عامل الشحن مثل **Filebeat** استخدم `output.console`/HTTP output مع `processor` مناسب أو شغّل عامل SIME Agent الذي يدعم القراءة من الملفات؛ لا تستخدم Syslog لسجلات JSON الكبيرة.

## 4. ماذا تطبّع المنصة؟

- حقول ECS: `@timestamp`, `source`, `destination`, `network` (`transport`, `protocol`, `community_id`, `bytes`), `dns`, `http`, `url`, `tls`, `file`, `rule`, `event`, `observer`, `labels`.
- `collector.source_type` = `suricata` أو `zeek`.
- `event.dataset` = `suricata.eve` أو `zeek.<log_type>`.
- `observer.product` / `vendor` = Suricata/OISF أو Zeek/Zeek Project.
- تنبيهات Suricata تُحفظ كأحداث `event.kind=alert` مع `rule.id/name/source_engine=suricata` وتعيين MITRE عند توفره.
- ملاحظات Zeek (`notice`) وتطابق Intel (`intel`) تصبح `event.kind=alert`.
- يُحفظ السجل الخام دائماً في `raw_events` (مع البصمة والسلسلة)، ثم يظهر في:
  - **الأحداث** و**البحث والاستعلام (SPL)**.
  - **اللوحة** (حسب `source_type`).
  - **التقارير** (اختر Zeek أو Suricata في نطاق المصدر).
  - **الترحيل** للمشروعين 2 و3 (events/alerts + raw للمشروع 3).

## 5. خطوات التحقق

1. من الواجهة: **مصادر السجلات** اختر نوع المصدر `Zeek (مستشعر شبكة)` أو `Suricata (IDS)` أو أضف المصدر يدوياً.
2. تأكد من ظهور المصدر ضمن المصادر النشطة بعد استقبال أول دفعة.
3. افتح **الأحداث** أو **البحث والاستعلام**:
   ```
   source=suricata | stats count by event.action
   source=zeek | top 10 event.action
   source=suricata severity>=7
   ```
4. تحقق من بقاء السجل الخام في `raw_events` عبر واجهة API: `GET /api/v1/events/raw/{raw_id}`.

## 6. توصيات تشغيلية

- ابدأ بحجم محدود: مرآة منفذ الخروج/السيرفرات ونطاق VLAN محدد، ثم وسّع.
- لا ترسل `flow` و`stats` إن لم تكن تحتاجهما؛ حجمهما كبير.
- راقب `X-Has-More`/دفعات السحب وأزل التكرار بـ `event_id`.
- استخدم فلاتر `source_types=["zeek"]` أو `["suricata"]` عند الاشتراكات في الترحيل.
