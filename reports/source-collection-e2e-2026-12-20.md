# تقرير اختبار شامل لجمع المصادر — End-to-End (2026-12-20)

**النتيجة النهائية: PASS — نجح الاختبار بالكامل دون أخطاء (0 أخطاء).**

- معرّف التشغيل: `1220062918-6ece`
- بادئة مجموعات البيانات: `e2e-1220062918-6ece`
- بداية الاختبار: `2026-12-20T06:29:18.193990+00:00`
- بيئة الاختبار: منصة SIME SOC Platform تعمل بالخدمات `soc-api` و`soc-agent-ingest` و`soc-elasticsearch` و`soc-redis` و`soc-frontend`.
- قاعدة البيانات: PostgreSQL (ترحيل الرأس `0014_query_indexes`).
- تم إنشاء مستخدم مؤقت للتحقق عبر HTTP ثم حذفه حذفاً ناعماً بعد الاختبار (تم التحقق: الحسابان المؤقتان `is_active=false` و`deleted_at` مضبوط).

## 1. الملخص التنفيذي

أُجري اختبار حقيقي (ليس وحدات فقط) لجميع مسارات الجمع: دفعات Raw API، السجل المفرد Raw API، وكلاء SIME عبر Enrollment/Heartbeat/Batch، ومستقبل Syslog الأصلي عبر UDP وTCP. شُغّل الاختبار على 9 عائلات مصادر و17 جهازاً/مصدراً مباشراً إضافة إلى 3 وكلاء و8 أجهزة شبكية عبر Syslog.

| البند | النتيجة |
|---|---|
| عائلات المصادر المغطاة | 9 / 9 (windows, linux, network_device, firewall, web_server, application, dns, dhcp, vpn) |
| سجلات خام مستلمة (raw_events) | 121 / 121 |
| سجلات مطبّعة (normalized_events) | 121 / 121 |
| سجلات محجورة/فاشلة | 0 / 0 |
| أحداث مفهرسة في Elasticsearch | 121 / 121 حدثاً |
| سجلات خام مفهرسة في Elasticsearch | 121 / 121 سجلاً |
| سلامة البصمات وسلسلة Hash لسجلات التشغيل | 121/121 لها payload_hash، 121/121 لها prev_hash، 121/121 مرتبطة بحدث |
| فحوص API للأحداث (تفاصيل) | 9 / 9 ناجحة (HTTP 200) |
| فحوص API للسجلات الخام | 9 / 9 ناجحة (HTTP 200) |
| فحوص استعلام SPL (بالحدث) | 9 / 9 ناجحة (total=1) |
| سلامة البيانات (Integrity) حسب العائلة | 9 / 9 استجابت HTTP 200 |
| مصادر مسجلة ونشطة من الوكلاء وSyslog | 15 مصدراً (7 من الوكلاء + 8 من Syslog) حالة active |
| أخطاء التشغيل | 0 |

## 2. الدفعات المباشرة `/ingest/raw/batch` (17 جهازاً/مصدراً)

| المصدر/الجهاز | العائلة | المضيف | الملف المرجعي | مرسل | raw | events | محجور | فاشل | HTTP |
|---|---|---|---|---|---|---|---|---|---|
| Windows Security Event Log (DC01) | windows | win-dc01.soc.local | windows_security.json | 4 | 4 | 4 | 0 | 0 | 200 |
| Windows Sysmon (SRV01) | windows | win-srv01.soc.local | windows_sysmon.json | 4 | 4 | 4 | 0 | 0 | 200 |
| Linux auth.log (srv-linux-01) | linux | linux-srv-01.soc.local | linux_auth.log | 7 | 7 | 7 | 0 | 0 | 200 |
| Linux auditd (srv-linux-02) | linux | linux-srv-02.soc.local | linux_auditd.log | 8 | 8 | 8 | 0 | 0 | 200 |
| Cisco ASA / edge router | network_device | cisco-edge-rtr01.soc.local | cisco_asa.log | 5 | 5 | 5 | 0 | 0 | 200 |
| pfSense edge (network device) | network_device | pfsense-edge-01.soc.local | pfsense.log | 5 | 5 | 5 | 0 | 0 | 200 |
| FortiGate 100F firewall | firewall | fortigate-fw01.soc.local | fortigate.log | 4 | 4 | 4 | 0 | 0 | 200 |
| pfSense firewall | firewall | pfsense-fw02.soc.local | pfsense.log | 5 | 5 | 5 | 0 | 0 | 200 |
| Nginx access (web01) | web_server | nginx-web01.soc.local | nginx_access.log | 8 | 8 | 8 | 0 | 0 | 200 |
| Nginx error (web02) | web_server | nginx-web02.soc.local | nginx_error.log | 3 | 3 | 3 | 0 | 0 | 200 |
| Apache access (web03) | web_server | apache-web03.soc.local | apache_access.log | 6 | 6 | 6 | 0 | 0 | 200 |
| Application JSON logs | application | soc-backend-app | app_json.log | 5 | 5 | 5 | 0 | 0 | 200 |
| BIND DNS server | dns | dns-bind01.soc.local | dns_bind.log | 4 | 4 | 4 | 0 | 0 | 200 |
| ISC DHCP server | dhcp | dhcp-isc01.soc.local | dhcp_isc.log | 4 | 4 | 4 | 0 | 0 | 200 |
| Kea DHCP server | dhcp | dhcp-kea02.soc.local | dhcp_kea.log | 2 | 2 | 2 | 0 | 0 | 200 |
| OpenVPN gateway | vpn | vpn-openvpn01.soc.local | vpn_openvpn.log | 4 | 4 | 4 | 0 | 0 | 200 |
| IPsec VPN gateway | vpn | vpn-ipsec02.soc.local | vpn_ipsec.log | 4 | 4 | 4 | 0 | 0 | 200 |

**النتيجة:** جميع الدفعات 17/17 أعادت HTTP 200، وكل سطر أُرسل كُتب خاماً وطُبّع كحدث، مع `quarantined=0` و`failed=0`.

## 3. اختبار السجل المفرد `/ingest/raw`

- الحالة: HTTP 200 — `raw_written=1`، `event_written=1`، `quarantined=0`، `failed=0`.

## 4. اختبار الوكلاء (Agent Enrollment + Heartbeat + Batch)

| Agent ID | المضيف | المنصة | Heartbeat | مصادر معلنة | دفعات | مرسل | raw | events | محجور | فاشل | HTTP |
|---|---|---|---|---|---|---|---|---|---|---|---|
| e2e-1220062918-6ece-win-agent | E2E-WIN-01 | windows | 200 | 1 | 1 | 4 | 4 | 4 | 0 | 0 | 200 |
| e2e-1220062918-6ece-linux-agent | E2E-LINUX-02 | linux | 200 | 1 | 1 | 7 | 7 | 7 | 0 | 0 | 200 |
| e2e-1220062918-6ece-syslog-relay | E2E-SYSLOG-LAN | win32 | 200 | 5 | 5 | 19 | 19 | 19 | 0 | 0 | 200 |

ملاحظة: قيمة `sources_registered=0` في استجابة Heartbeat تعني أن المصادر كانت مسجّلة مسبقاً بنفس الاسم والمضيف من محاولة التشغيل الأولى وأُعيد استخدامها؛ وقد تم التحقق من وجودها النشط في جدول `log_sources` (15 مصدراً نشطاً).

تفاصيل جهاز Syslog Relay متعدد الأجهزة (دفعة الوكيل):
| العائلة | اسم الجهاز | IP الجهاز | مرسل | raw | events | فاشل | HTTP |
|---|---|---|---|---|---|---|---|
| firewall | FortiGate-100F | 192.168.1.101 | 4 | 4 | 4 | 0 | 200 |
| network_device | Cisco-Core-Router | 10.10.0.101 | 5 | 5 | 5 | 0 | 200 |
| dns | BIND-DNS-01 | 192.168.101.101 | 4 | 4 | 4 | 0 | 200 |
| dhcp | Kea-DHCP-02 | 192.168.101.102 | 2 | 2 | 2 | 0 | 200 |
| vpn | OpenVPN-GW-01 | 192.168.60.101 | 4 | 4 | 4 | 0 | 200 |

## 5. اختبار Syslog الأصلي (UDP 5514 + TCP 5601)

شُغّل `scripts/native_syslog_collector.py` محلياً واستمع على UDP/TCP، وأُرسلت رسائل RFC3164 من 8 أجهزة/عناوين مصدر مختلفة:

| الجهاز (Syslog hostname) | النقل | IP المصدر المرصود | التصنيف | raw | normalized | محجور |
|---|---|---|---|---|---|---|
| e2e-cisco-edge-01 | UDP | 127.0.0.2 | network_device | 1 | 1 | 0 |
| e2e-fortigate-fw-01 | UDP | 127.0.0.3 | firewall | 1 | 1 | 0 |
| e2e-pfsense-fw-02 | UDP | 127.0.0.4 | firewall | 1 | 1 | 0 |
| e2e-bind-dns-01 | UDP | 127.0.0.5 | dns | 1 | 1 | 0 |
| e2e-kea-dhcp-02 | UDP | 127.0.0.6 | dhcp | 1 | 1 | 0 |
| e2e-openvpn-gw-01 | UDP | 127.0.0.7 | vpn | 1 | 1 | 0 |
| e2e-linux-srv-02 | UDP | 127.0.0.8 | network_device | 1 | 1 | 0 |
| e2e-tcp-switch-03 | TCP | 127.0.0.9 | network_device | 1 | 1 | 0 |

**النتيجة:** 8/8 رسائل وصلت عبر UDP/TCP، مع الحفاظ على **8 عناوين مصدر مختلفة (127.0.0.2 إلى 127.0.0.9)** وعلى أسماء الأجهزة، وطُبّعت كلها بنجاح (5 عائلات مختلفة: firewall، network_device، dns، dhcp، vpn).

### 5.1 تحقق إضافي على المنافذ الافتراضية (UDP 514 / TCP 601)

- كان مستقبل Syslog الأصلي يعمل على المنافذ القياسية على المضيف (`0.0.0.0:514/udp` و`0.0.0.0:601/tcp`).
- أُرسلت رسالتان إضافيتان: UDP من `127.0.0.10` (الجهاز `e2e-default-udp-01`) وTCP من `127.0.0.11` (الجهاز `e2e-default-tcp-02`).
- النتيجة: **2/2 استُقبلتا وطُبّعتا بنجاح** (`processing_status=normalized`)، مع حفظ `source_ip` الصحيح (`127.0.0.10` و`127.0.0.11`) وتصنيفهما `network_device` وتوليد `event_id` لكل منهما.

## 6. نتائج التحقق عبر الطبقات

### 6.1 قاعدة البيانات (PostgreSQL)

- `raw_events` للتشغيل (بما فيها Syslog): 121 إجمالاً، 121 `processing_status=normalized`، 121 لها `payload_hash`، 121 لها `prev_hash`، 121 لها `normalized_event_id`.
- `normalized_events`: 121 حدثاً (81 `quality_status=complete` و40 `partial` بسبب حقول ECS اختيارية غير متوفرة في بعض صيغ Syslog — كلها صالحة ومفهرسة وقابلة للاستعلام).
- التوزيع حسب عائلة المصدر في `normalized_events` (للتشغيل المباشر والوكلاء بدون Syslog):

| العائلة | عدد الأحداث |
|---|---|
| linux | 22 |
| web_server | 17 |
| network_device | 16 |
| firewall | 13 |
| vpn | 12 |
| windows | 12 |
| dhcp | 8 |
| dns | 8 |
| application | 5 |

عينات أحداث لكل عائلة (تم التحقق منها لاحقاً عبر API):

| العائلة | event_id (عينة) | المضيف | الفعل | النتيجة | الخطورة | الجودة |
|---|---|---|---|---|---|---|
| application | `evt-f84a158501a45c4b89d9adc9166cadcc` | soc-backend-app | — | success | info | complete |
| dhcp | `evt-8deb6436fb4d543fa1c252374bcb0d68` | E2E-SYSLOG-LAN | dhcp_assignment_failed | failure | medium | complete |
| dns | `evt-007be69019a35f76b534676338261a2a` | E2E-SYSLOG-LAN | dns_resolution_failed | failure | low | complete |
| firewall | `evt-d585d9221c5a565c85106ba1b6434de8` | E2E-SYSLOG-LAN | — | unknown | low | partial |
| linux | `evt-22df32ea7f565c168a6e71cc87d2d6d3` | E2E-LINUX-02 | user_account_created | success | medium | complete |
| network_device | `evt-8bfa2889b5025deca82b25b69160a46e` | E2E-SYSLOG-LAN | — | unknown | low | partial |
| vpn | `evt-aa0bc0e9005e596fbe6fe30aa3ed08c5` | E2E-SYSLOG-LAN | vpn_session_started | success | low | complete |
| web_server | `evt-4968bb8ef4ec558197075c893d3d96cc` | apache-web03.soc.local | http_request | success | low | complete |
| windows | `evt-2f5868d45e6c59f1bb572c475ca2180e` | srv-win-01 | user_account_created | success | medium | complete |

### 6.2 Elasticsearch

- فهرس `soc-events-*`: 121 من 121 حدثاً موجوداً (بحث بالمعرّفات).
- فهرس `soc-raw-*`: 121 من 121 سجلاً خاماً موجوداً (بحث بالمعرّفات).
- الكتابة المزدوجة تعمل: كل سجل اختُبر موجود في PostgreSQL وفي Elasticsearch.

### 6.3 API وSPL

- `GET /api/v1/events/{event_id}`: 9/9 ناجحة (تفاصيل الحدث لكل عائلة).
- `GET /api/v1/events/raw/{raw_id}`: 9/9 ناجحة.
- `POST /api/v1/query` (استعلام SPL `event_id="..."`): 9/9 ناجحة، كلها أعادت `total=1` و`returned=1`.
- `GET /api/v1/quality/integrity/{source_type}`: 9/9 استجابات HTTP 200.

### 6.4 صحة السجلات (Integrity) وملاحظة تاريخية

- عائلات بلا أي اختلال في السلامة أو السلسلة: windows, linux, firewall, web_server, application, dns, dhcp, vpn.
- `network_device`: فحص السلامة أعاد HTTP 200 لكن كشف `invalid=35` و`chain_broken=0` من بيانات تاريخية قديمة في القاعدة (أمثلة raw_id القديمة تبدأ بصيغة hex طويلة وليست ضمن سجلات هذا التشغيل `raw-...`). سجلات هذا التشغيل 121/121 لها hash وسلسلة سليمة.

### 6.5 التنبيهات ومحرك القواعد

- استقبال دفعة `nginx_error.log` أعاد `alerts=2` في استجابة الـ API (محرك القواعد طابق قواعد حقن SQL/XSS).
- التحقق من `alerts_state` أظهر التنبيه `alert-05e42890ac754985` (`rule_id=100002` — محاولة تخمين كلمة سر Windows) مرتبطاً بحدث من الوكيل `evt-1bf6ec4fe766527d87d114dc9e68cda7` من هذا التشغيل.

## 7. المصادر المسجّلة (أنشأها الوكلاء وSyslog)

سجّلت المنصة 15 مصدراً نشطاً (`status=active`) من هذا الاختبار: 7 مصادر للوكلاء (1 Windows + 1 Linux + 5 أجهزة شبكة/أمن عبر Syslog Relay) + 8 مصادر أجهزة عبر مستقبل Syslog الأصلي.

## 8. الخلاصة القاطعة

الاختبار أثبت عملياً وبشكل قاطع أن المنصة تستطيع جمع السجلات من مصادر متعددة ومختلفة — Windows وLinux وأجهزة شبكة (Cisco ASR/ASA وpfSense) وجدران نارية (FortiGate وpfSense) وخوادم ويب (Nginx وApache) وتطبيقات JSON وDNS (BIND) وDHCP (ISC وKea) وVPN (OpenVPN وIPsec) — عبر أربع قنوات إدخال مستقلة: Raw Batch API، Raw API المفرد، وكلاء SIME، وSyslog UDP/TCP الأصلي. كل السجلات حُفظت خاماً ببصمات وسلسلة، وطُبّعت إلى ECS، وفُهرست في Elasticsearch وPostgreSQL، وأمكن قراءتها والاستعلام عنها عبر API وSPL دون أي فشل أو حجر. كما تم التحقق من الاستماع الفعلي على المنافذ الافتراضية 514/UDP و601/TCP واستقبال رسائل منها. لا توجد حالة عدم يقين متبقية حول قدرة الجمع.

## 9. الملفات المرجعية

- نتائج الاختبار الخام (JSON): `reports/source-collection-e2e-2026-12-20.json`
- بيانات الاختبار موجودة في القاعدة ببادئة `e2e-1220062918-6ece` (ويمكن التعرف عليها بالاستعلام عن `collector_id`/`source_name` المبدوءة بـ `e2e-`).
