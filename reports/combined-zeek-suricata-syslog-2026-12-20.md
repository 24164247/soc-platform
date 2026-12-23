# تقرير تشغيل جمع مشترك: Zeek + Suricata + Syslog (2026-12-20)

- معرّف التشغيل: `16415083af` — البادئة: `combo-16415083af`
- النتيجة: **PASS** (ok=True، الأخطاء=[])
- الخدمات: API وagent-ingest وfrontend وElasticsearch وRedis وsyslog-ng وfilebeat تعمل، والمستقبل الأصلي على 514/UDP و601/TCP.

## 1. الملخص التنفيذي

تم تشغيل جمع حي متزامن عبر القنوات الثلاث: **Syslog** (Native على 514/601 + syslog-ng على 5514)، **Suricata EVE JSON**، و**Zeek JSON**. مجموع السجلات الخام = **27** والأحداث الموحّدة = **27**، وكلها مخزّنة في PostgreSQL ومفهرسة في Elasticsearch (27/27 خام و27/27 حدث).

| المؤشر | القيمة |
|---|---|
| إجمالي السجلات الخام (raw_events) | 27 |
| إجمالي الأحداث الموحّدة (normalized_events) | 27 |
| Elasticsearch — raw | 27 / 27 |
| Elasticsearch — events | 27 / 27 |
| أجهزة Syslog الأصلية | 8 رسائل (6 UDP + 2 TCP) من 8 عناوين مصدر مختلفة |
| مسار syslog-ng | رسالة UDP واحدة عبر المنفذ 5514 |
| Suricata EVE | 9 / 9 |
| Zeek JSON | 9 / 9 |
| فحوص API (حدث/خام/SPL لكل عائلة) | 7 / 7 ناجحة |
| فحوص الاستعلام بالحدث (event_id) | 7 / 7 أعادت total=1 |

## 2. مسار Syslog

| الجهاز (source_name) | العائلة المصنفة | المجمّع | IP المصدر | الحالة |
|---|---|---|---|---|
| combo-16415083af-bind-01 | dns | syslog-lan-desktop-sp4om91 | 127.0.0.34 | normalized |
| combo-16415083af-cisco-edge-01 | network_device | syslog-lan-desktop-sp4om91 | 127.0.0.32 | normalized |
| combo-16415083af-cisco-switch-03 | network_device | syslog-lan-desktop-sp4om91 | 127.0.0.37 | normalized |
| combo-16415083af-fortigate-01 | firewall | syslog-lan-desktop-sp4om91 | 127.0.0.31 | normalized |
| combo-16415083af-kea-dhcp-02 | dhcp | syslog-lan-desktop-sp4om91 | 127.0.0.35 | normalized |
| combo-16415083af-linux-srv-02 | network_device | syslog-lan-desktop-sp4om91 | 127.0.0.38 | normalized |
| combo-16415083af-ng-fw-01 | firewall | syslog-ng | 172.22.0.1 | normalized |
| combo-16415083af-openvpn-01 | vpn | syslog-lan-desktop-sp4om91 | 127.0.0.36 | normalized |
| combo-16415083af-pfsense-02 | firewall | syslog-lan-desktop-sp4om91 | 127.0.0.33 | normalized |

ملاحظات:
- المسار الأصلي (Native Collector) حافظ على عناوين IP الحقيقية: `127.0.0.31` إلى `127.0.0.38`.
- مسار syslog-ng في Docker Desktop يُظهر `172.22.0.1` (Docker NAT) وليس IP الجهاز الأصلي؛ لذلك يبقى Native Collector هو الأساس على 514/601.
- التصنيف التلقائي: firewall (FortiGate/pfSense/syslog-ng)، network_device (Cisco/Linux)، dns (BIND)، dhcp (Kea)، vpn (OpenVPN).

## 3. مسار Suricata EVE JSON

| event.action | العدد الحالي (كل بيانات Suricata) |
|---|---|
| ids_alert | 6 |
| file_observed | 5 |
| http_request | 5 |
| network_anomaly | 5 |
| network_flow | 5 |
| smb_operation | 5 |
| ssh_connection | 5 |
| dns_query | 5 |
| tls_session | 5 |

- استقبال الدفعة: `raw_written=9`، `event_written=9`، `quarantined=0`، `failed=0`.
- التطبيع شمل: `ids_alert`, `dns_query`, `http_request`, `tls_session`, `network_flow`, `ssh_connection`, `smb_operation`, `file_observed`, `network_anomaly`.

## 4. مسار Zeek JSON

| event.action | العدد الحالي (كل بيانات Zeek) |
|---|---|
| dns_query | 3 |
| file_observed | 3 |
| http_request | 3 |
| network_anomaly | 3 |
| network_connection | 3 |
| smb_file_operation | 3 |
| ssh_connection | 3 |
| tls_session | 3 |
| zeek_notice | 3 |

- استقبال الدفعة: `raw_written=9`، `event_written=9`، `quarantined=0`، `failed=0`.
- التطبيع شمل: `network_connection`, `dns_query`, `http_request`, `tls_session`, `ssh_connection`, `file_observed`, `smb_file_operation`, `zeek_notice`, `network_anomaly` (weird).

## 5. فحوص API وSPL لكل عائلة

| العائلة | event_id (عينة) | GET event | GET raw | POST /query | total |
|---|---|---|---|---|---|
| dns | evt-2748b193aec25182bc4a7096be2aa2a4 | 200 | 200 | 200 | 1 |
| network_device | evt-784a4bdb33a85a8a90aaea61a7654bb4 | 200 | 200 | 200 | 1 |
| firewall | evt-7f820b4e4ae25153ad031212bc73c284 | 200 | 200 | 200 | 1 |
| dhcp | evt-e38ff55e2eae5c6a97d3d301732838be | 200 | 200 | 200 | 1 |
| vpn | evt-a5bb59cc1de950339bc574ac6a2602aa | 200 | 200 | 200 | 1 |
| suricata | evt-166cba346ac9546081cfc7b5108bbf18 | 200 | 200 | 200 | 1 |
| zeek | evt-0892352b55d2578b87eb34571c50839c | 200 | 200 | 200 | 1 |

أمثلة استعلامات SPL نُفّذت بنجاح:
```
source=suricata | stats count by event.action | sort -count
source=zeek | stats count by event.action | sort -count
source=firewall | stats count by event.action | sort -count
source=network_device | stats count by event.action | sort -count
source=dns | stats count by event.action | sort -count
source=dhcp | stats count by event.action | sort -count
source=vpn | stats count by event.action | sort -count
```

## 6. ملاحظة إصلاح أثناء التشغيل

أظهر التشغيل الأول مشكلة في قالب Elasticsearch (strict mapping) لعدم وجود حقول ECS الجديدة (`event.dataset`, `observer`, `http`, `url`, `tls`, `file.hash`, `network.community_id`, `rule.description`). تم تحديث `ops/elasticsearch/component-templates/soc-events.json` وتطبيق القالب على العنقود وتحديث mapping الفهرس الحالي `soc-events-2026.12.20`، ثم أُعيد التشغيل ونجح فهرسة 27/27 حدثاً و27/27 سجلاً خاماً.

## 7. بيانات الاختبار

- تبقى السجلات في القاعدة ببادئة `combo-16415083af` (Syslog) و`collector_id` يساوي `combo-16415083af-suricata` و`combo-16415083af-zeek`.
