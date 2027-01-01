<div align="center">
  <img src="docs/assets/banner.png" alt="SIME SOC Platform — منصة المراقبة الأمنية وإدارة السجلات المركزية" width="100%" />
</div>

<div align="center">

### منصة المراقبة الأمنية وإدارة السجلات المركزية

**من السجل الخام إلى الحدث الموحّد والتنبيه الأوّلي والاستعلام والتحقيق — في مسار واحد، لحظي، وقابل للتدقيق.**

[![CI](https://github.com/maar711/sime-soc-platform/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/maar711/sime-soc-platform/actions/workflows/ci.yml)
[![Publish container images](https://github.com/maar711/sime-soc-platform/actions/workflows/docker-publish.yml/badge.svg?branch=main)](https://github.com/maar711/sime-soc-platform/actions/workflows/docker-publish.yml)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white)
![React 18](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=111)
![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![Elasticsearch 8](https://img.shields.io/badge/Elasticsearch-8.17-005571?logo=elasticsearch&logoColor=white)
![Zeek + Suricata](https://img.shields.io/badge/sensors-Zeek%20%7C%20Suricata-2E8A78)
![SPL query](https://img.shields.io/badge/query-SPL%20engine-0F6C8C)
![Docker ready](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white)
![Unit tests](https://img.shields.io/badge/unit%20tests-1%2C550-2DE2A6)
![Goals](https://img.shields.io/badge/project%20goals-21%2F21-2DE2A6)

</div>

---

> **حالة المشروع:** مكتمل وظيفياً وقابل للتشغيل والاختبار — يجري تحسينه دورياً. النسخة الحالية تغطي الجمع، التطبيع، الجودة، البحث SPL، الكشف وإدارة القواعد، مستشعرات الشبكة، التقارير، والتسليم الموقّع.

## نظرة تنفيذية

**SIME SOC Platform** منصة مراقبة أمنية وإدارة سجلات مركزية (Log Management / SIEM-lite) تُبنى لتكون **الطبقة الأساسية في بيئة SOC متعددة المشاريع**: تستقبل السجلات من مصادر متعددة، تفكّ ترميزها، توحّدها في مخطط **ECS** واحد، تخزّنها وتحفظ سلامتها، تفهرسها للبحث، تولّد **التنبيه الأولي** بقواعد قابلة للإدارة، وتعرضها في لوحة وتقارير، ثم تسلّمها بعقود موثّقة وموقّعة إلى المشروعين 2 و3.

> **المشروع الأول في بيئة SOC معيارية** — مشروع تخرّج من كلية علوم الحاسوب وتقنية المعلومات، جامعة صنعاء.

## المشكلة التي يحلها المشروع

| التحدي في بيئات SOC والمؤسسات | كيف تحلّه SIME SOC |
|---|---|
| تشتّت السجلات بين Windows وLinux والراوترات والجدران وخوادم الويب والتطبيقات وDNS/DHCP/VPN | طبقة جمع موحّدة لـ **11 نوع مصدر**: 9 عائلات سجلات + مستشعرا شبكة (Zeek وSuricata) |
| اختلاف صيغ السجلات وغياب مخطط موحّد يمنع الربط والتحليل | تطبيع كل المصادر إلى **ECS + `soc.*`** عبر 12 تعييناً موثّقاً وقابلاً للتوسعة |
| وجود أجهزة لا يمكن تثبيت وكيل عليها (راوترات، سويتشات، جدران، طابعات، ESXi، IoT/OT) | **Syslog جاهز** عبر مستقبل أصلي على `514/UDP` و`601/TCP` يحفظ IP الجهاز الحقيقي، ومسار `syslog-ng` للحاويات، دون الحاجة إلى Agent |
| صعوبة البحث والتحليل عبر الحقول والأحداث والسجلات | **لغة استعلام SPL** (بأسلوب Splunk) للبحث عن حقل أو صف أو حدث أو سجل باستخدام `field=value` والأنابيب `stats` و`top` و`rare` و`sort` و`where` |
| عدم رؤية حركة الشبكة بين الأجهزة أو الأجهزة الصامتة | دعم **Zeek JSON** و**Suricata EVE JSON** كمصدرين شبكيين وتوحيدهما في نفس مخزن الأحداث وواجهة البحث |
| ضجيج التنبيهات وغياب حاكمية القواعد | **محرك قواعد** مع **صفحة إدارة قواعد** كاملة: إنشاء/تعديل/تعطيل/حذف/إعادة ضبط/اختبار على أحداث حديثة + قياس الإيجابيات الكاذبة + تدقيق |
| فقدان السجلات الخام أو التلاعب بها | حفظ السجل الخام غير القابل للتعديل مع `SHA-256` وسلسلة `prev_hash`، و**DLQ** لكل سجل فاشل مع سبب الرفض وإمكانية إعادة المعالجة |
| بطء أو غياب التسليم للمشاريع/الفرق اللاحقة | تسليم آلي بعقود JSON Schema: **Pull NDJSON بـ Cursor**، **Webhook بتوقيع HMAC-SHA256**، و**Replay** تاريخي، مع تسليم `events` و`alerts` و`raw_events` |
| متطلبات أمنية وتدقيقية في المؤسسات | مصادقة JWT + Refresh، Argon2id، 7 أدوار RBAC، نطاق بيانات بالأصول (منع IDOR)، مفاتيح API بنطاقات، سجل تدقيق، CSRF، Rate limiting، وترويسات أمان |
| الحاجة إلى تقارير جاهزة للإدارة والتحقيق | تقارير PDF عربي وPowerPoint وExcel وJSON وCSV، لوحة لحظية SSE، وأصول مع Timeline ودرجة خطر |

## الغرض من المشروع ولمن?

- **الغرض:** بناء مسار موحّد وقابل للتشغيل والتدقيق يحوّل السجلات المتناثرة إلى حدث موحّد وتنبيه أولي قابل للتفسير، ويشكّل نقطة التسليم الموثوقة لبقية أنظمة SOC.
- **الجهات المستهدفة:** فرق SOC الداخلية، الشركات والمؤسسات التي تدير بنية شبكية مختلطة، مزودو الخدمات الأمنية المُدارة (MSSPs)، الجامعات ومختبرات البحث، وأي مؤسسة تريد مركز سجلات مركزياً دون الاعتماد الكامل على وكلاء على كل جهاز.
- **قيمة اقتصادية:** حل مفتوح المصدر قابل للنشر عبر Docker، لا يتطلب تراخيص SIEM تجارية، مع عقود تكامل تسمح بربطه بأدوات التحليل والاستجابة.

## منظومة SIME — المشاريع الثلاثة

| # | المشروع | الدور | المستودع |
|---|---|---|---|
| 1 | **SIME SOC Platform** | جمع السجلات، توحيد ECS، الاستعلام SPL، الكشف الأولي، وإدارة القواعد والتسليم الموقّع | [sime-soc-platform](https://github.com/maar711/sime-soc-platform) |
| 2 | **SIME Threat Intelligence** | إثراء CTI/MITRE، الارتباط، كشف الشذوذ، وML | [sime-threat-intelligence-platform](https://github.com/maar711/sime-threat-intelligence-platform) |
| 3 | **SIME Incident Response** | إدارة الحالات، الأدلة وسلسلة الحيازة، والاستجابة | [sime-incident-response-platform](https://github.com/maar711/sime-incident-response-platform) |

يتكامل المشروع الأول مع الثاني والثالث عبر Webhook/Pull موقّع HMAC، ويسلّم الثاني حزم `threat-incident.v1` إلى الثالث.

## المنصة في سطور

تستقبل المنصة السجلات من **9 عائلات** (Windows، Linux، أجهزة الشبكة، جدار الحماية، خادم الويب، التطبيقات، DNS، DHCP، VPN) ومن **مستشعري شبكة** (Zeek، Suricata)، ثم تمرّ في خط أنابيب واحد:

**الجمع → السجل الخام + سلسلة Hash → فك الترميز → التطبيع ECS → التحقق والجودة/DLQ → PostgreSQL + Elasticsearch → محرك القواعد → التنبيه الأولي → البحث SPL / إدارة القواعد / اللوحة / الأصول / التقارير → التسليم للمشروعين 2 و3.**

المنصة ليست عرضاً تجريبياً: لوحة المعلومات تعرض بيانات فعلية، كل واجهة محمية بالمصادقة وRBAC، وكل عملية حسّاسة تُسجَّل في سجل تدقيق غير قابل للتعديل.

## أبرز القدرات

| الوحدة | ما تقدّمه |
|---|---|
| **الجمع** | `/ingest/raw` و`/ingest/raw/batch` و`/ingest/pipeline/run`، وكلاء Windows/Linux، جسر أرشيف Wazuh، بروتوكول الوكيل `:8081` |
| **Syslog** | مستقبل أصلي على `514/UDP` و`601/TCP` يحافظ على IP المصدر الحقيقي + مسار `syslog-ng` + `syslog_bridge` + Filebeat، وتصنيف تلقائي للعائلات |
| **مستشعرات الشبكة** | Zeek JSON (conn/dns/http/tls/ssh/files/notice/weird...) وSuricata EVE JSON (alert/dns/http/tls/flow/ssh/smb/fileinfo/anomaly) مع تطبيع ECS كامل |
| **التطبيع** | 12 تعييناً لـ ECS لكل عائلة مصدر + مستشعرات الشبكة، مع JSON Schema موقّع الإصدار (`raw-log.v1`, `normalized-event.v1`) |
| **الجودة وسلامة السجل** | تحقق المخطط، حفظ الخام غير القابل للتعديل، `SHA-256`، سلسلة `prev_hash`، DLQ، إعادة معالجة، درجة جودة، وتقارير سلامة |
| **التخزين والفهرسة** | PostgreSQL 16 (البيانات الوصفية والأحداث والتنبيهات)، Elasticsearch 8.17 (فهرس البحث، Component/Index Templates، ILM)، Redis للعتبات والكاش |
| **البحث SPL** | محرك استعلام بأسلوب Splunk للبحث بالحقول والصفوف والأحداث والسجلات: `field=value`, `!=`, `>`, `<`, `AND/OR/NOT`, `*`, `earliest/latest`، والأنابيب `stats`, `top`, `rare`, `fields`, `sort`, `head`, `where` + صفحات API وواجهة `/query` |
| **الكشف وإدارة القواعد** | محرك قواعد مع عتبات ونوافذ زمنية ودمج تكرار ودرجات خطر وSLA؛ 10 قواعد مدمجة + قواعد مخصصة غير محدودة؛ صفحة `/rules` لإنشاء/تعديل/تعطيل/حذف/إعادة ضبط/اختبار القواعد وقياس FP؛ ترقية ديناميكية لقواعد Wazuh (level ≥ 7) |
| **التنبيهات** | `alerts_state` في PostgreSQL + فهرس `soc-alerts-*`، طابور Triage، إقرار/إسناد/إغلاق، ملاحظات، مؤشر إيجابيات كاذبة، وتدفق لحظي |
| **اللوحة والعرض** | لوحة لحظية SSE، مؤشرات EPS، توزيع الخطورة والمصادر، طوبولوجيا الأصول، وبحث/تصفية في الأحداث |
| **الأصول ونطاق البيانات** | CRUD، استيراد JSON/CSV، Timeline، درجة خطر، مجموعات أصول، ونطاق بيانات على مستوى الدور لمنع IDOR |
| **الهوية والصلاحيات** | تسجيل دخول، JWT + Refresh، Argon2id، قفل الحساب، استعادة كلمة السر، 7 أدوار RBAC، مفاتيح API بنطاقات صلاحيات وإبطال فوري، وتدقيق شامل |
| **التقارير** | PDF عربي، PowerPoint، Excel، JSON، CSV، ونسخ احتياطي |
| **التسليم** | اشتراكات مستقلة للمشروعين 1/2/3: Pull NDJSON مع Cursor/ack، Webhook HMAC-SHA256، Replay تاريخي، وموارد `events`/`alerts`/`raw_events` |
| **التشغيل** | Docker Compose، صور GHCR، فحص بنية تحتية، فحص أسرار، نسخ/استعادة، وCI عبر GitHub Actions |

## الأدوات والتقنيات

| الطبقة | الاختيار |
|---|---|
| **الخادم** | Python 3.12 · FastAPI 0.115 · Uvicorn · SQLAlchemy 2 (async) · Pydantic v2 |
| **قاعدة البيانات** | PostgreSQL 16 · Alembic (الرأس الحالي `0016`) |
| **البحث والتخزين المؤقت** | Elasticsearch 8.17 (ILM · Component/Index Templates) · Redis 7 |
| **الواجهة** | React 18 · TypeScript · Vite · TanStack Query |
| **الجمع** | SIME Endpoint Agent (Windows/Linux) · Wazuh 4.9 · Syslog-ng · Filebeat · Native Syslog Collector |
| **مستشعرات الشبكة** | Zeek (JSON logs) · Suricata (EVE JSON) عبر SPAN/TAP أو مرآة منفذ |
| **الأمان** | JWT HS256 + Refresh · Argon2id · RBAC (7 أدوار) · API Keys · CSRF · Rate limiting · Security headers · Audit log |
| **التقارير** | ReportLab · python-pptx · openpyxl · arabic-reshaper · python-bidi |
| **الجودة والاختبار** | pytest (1,550 وحدة + 69 تكامل) · ruff · mypy · ESLint · TypeScript · Vitest · Playwright |
| **التشغيل والنشر** | Docker · Docker Compose · GitHub Actions · GHCR · Alembic · PowerShell/Bash |

## المعمارية

<img src="docs/assets/architecture.svg" alt="معمارية SIME SOC Platform — الجمع، التطبيع، التخزين، الكشف، البحث SPL، والتسليم" width="100%" />

```mermaid
flowchart TB
  subgraph SRC["9 عائلات سجلات + مستشعرا شبكة"]
    LOGS[Windows · Linux · Network Device · Firewall · Web · Application · DNS · DHCP · VPN]
    SENSORS[Zeek JSON · Suricata EVE JSON]
  end
  LOGS --> COL["SIME Agent · Syslog 514/601 · Raw API · Wazuh / Filebeat"]
  SENSORS --> COL
  COL --> RAW["Raw Events + SHA-256 + prev_hash chain"]
  RAW --> NORM["Decode & Normalize → ECS + soc.*"]
  NORM --> Q["Validate / Quality / DLQ"]
  Q --> STORE["PostgreSQL + Elasticsearch"]
  STORE --> RULES["Rules Engine + Rules Management"]
  STORE --> QUERY["SPL Query Engine"]
  STORE --> DASH["Dashboard SSE · Events · Assets · Reports"]
  RULES --> ALERTS["Preliminary Alerts"]
  ALERTS --> DASH
  ALERTS --> HANDOFF["Handoff: NDJSON · Webhook · HMAC · Replay"]
  QUERY --> HANDOFF
  HANDOFF --> P2["Project 2 — Threat Intelligence"]
  HANDOFF --> P3["Project 3 — Incident Response"]
```

### مراحل خط الأنابيب

| المرحلة | المسؤول | المخرَج |
|---|---|---|
| الجمع | SIME Agent · Native Syslog · syslog-ng · Filebeat · Raw API · مستشعرات الشبكة | سجل خام + بصمة SHA-256 |
| فك الترميز | Wazuh Decoders / صيغ JSON للمستشعرات | حقول منظّمة |
| التطبيع | `normalization/` (12 تعييناً) | حدث ECS + `soc.*` |
| التحقق والجودة | JSON Schema + DLQ + سلسلة Hash | حدث صالح أو سبب رفض موثّق |
| التخزين | PostgreSQL + Elasticsearch | بيانات وصفية + فهرس بحث |
| الكشف وإدارة القواعد | `rules/` + جدول `rules` + صفحة `/rules` | تنبيه أوّلي قابل للتفسير |
| البحث والعرض | `query/` + React + SSE | نتائج SPL، لوحة، أحداث، أصول، تقارير |
| التسليم | Handoff Worker | NDJSON / Webhook موقّع للمشروعين ٢ و٣ |

## مؤشرات حجم المشروع

| المؤشر | القيمة |
|---|---|
| إجمالي ملفات الكود (Python · TypeScript · CSS · YAML) | **251 ملفاً** · نحو **71,000 سطر** |
| الخادم (Python) | **168 ملفاً** · نحو **44,000 سطر** (بما فيها الترحيلات) |
| وكيل الأجهزة (Python) | **21 ملفاً** · نحو **7,000 سطر** |
| الواجهة (TS/TSX/CSS) | **52 ملفاً** · نحو **18,600 سطر** · **19 صفحة** |
| واجهات REST | **132 مساراً** · **154 عملية API** |
| قاعدة البيانات | PostgreSQL + ترحيلات Alembic حتى الإصدار **0016** |
| تعيينات التطبيع ECS | **12** تعييناً (9 عائلات سجلات + Zeek + Suricata + قاعدة البيانات) |
| أنواع المصادر المدعومة | **11** (9 عائلات سجلات + مستشعرا شبكة) |
| قواعد الكشف المدمجة | **10** قواعد + قواعد مخصصة غير محدودة |
| أدوار RBAC | **7** أدوار |
| اختبارات الوحدة | **1,550** اختباراً ناجحاً |
| اختبارات التكامل | **69** اختباراً |
| اختبارات الواجهة | **2** اختبارات Vitest + تحقق آلي بـ Playwright |
| الأصول التوثيقية | **18+** وثيقة Markdown + **70+** لقطة/رسم توثيقي |
| اختبار جمع حي (E2E) | **121/121** سجل خام → مطبّع (9 عائلات) و**27/27** لتدفق Zeek + Suricata + Syslog (PostgreSQL وElasticsearch) |
| الأداء الموثّق | تطبيع 1,000 حدث: **P95 = 0.170 ms** |

> هذه المؤشرات مستخرجة من المستودع والتشغيل الفعلي؛ التفاصيل والأدلة في `reports/` و`docs/`.

## من الداخل — لقطات الشاشة

<p align="center">
  <img src="docs/assets/screenshots/02-dashboard.jpg" width="49%" alt="لوحة المراقبة اللحظية" />
  <img src="docs/assets/screenshots/13-query.jpg" width="49%" alt="لغة الاستعلام SPL — البحث والتجميع" />
</p>
<p align="center">
  <img src="docs/assets/screenshots/14-rules.jpg" width="49%" alt="صفحة قواعد الكشف وإدارة التنبيه الأولي" />
  <img src="docs/assets/screenshots/15-rules-editor.jpg" width="49%" alt="إنشاء قاعدة كشف جديدة" />
</p>
<p align="center">
  <img src="docs/assets/screenshots/16-rule-detail.jpg" width="49%" alt="تفاصيل القاعدة واختبارها" />
  <img src="docs/assets/screenshots/17-rule-test.jpg" width="49%" alt="نتيجة اختبار القاعدة على الأحداث الحديثة" />
</p>
<p align="center">
  <img src="docs/assets/screenshots/04-events.jpg" width="49%" alt="مستكشف الأحداث الموحّدة" />
  <img src="docs/assets/screenshots/05-alerts.jpg" width="49%" alt="قائمة التنبيهات" />
</p>
<p align="center">
  <img src="docs/assets/screenshots/06-assets.jpg" width="49%" alt="مخزون الأصول" />
  <img src="docs/assets/screenshots/07-sources.jpg" width="49%" alt="صحة مصادر السجلات" />
</p>
<p align="center">
  <img src="docs/assets/screenshots/08-quality.jpg" width="49%" alt="جودة البيانات وDLQ" />
  <img src="docs/assets/screenshots/09-reports.jpg" width="49%" alt="التقارير PDF وPowerPoint" />
</p>
<p align="center">
  <img src="docs/assets/screenshots/10-handoff.jpg" width="49%" alt="التسليم للمشروعين 2 و3" />
  <img src="docs/assets/screenshots/11-permissions.jpg" width="49%" alt="مصفوفة الصلاحيات" />
</p>

## التشغيل السريع

### أسرع طريق على Linux

```bash
git clone https://github.com/maar711/sime-soc-platform.git
cd sime-soc-platform
bash scripts/install-linux.sh
```

السكربت:
1. ينشئ `.env` بمفاتيح عشوائية.
2. يشغّل PostgreSQL وRedis وElasticsearch.
3. ينفّذ تهجيرات Alembic **قبل** إقلاع الـ API (حتى الرأس `0016`).
4. يشغّل الـ API والواجهة.
5. ينشئ حساب `admin` بكلمة سر مولّدة ويطبعها مرة واحدة.

| الخدمة | العنوان |
|---|---|
| الواجهة | <http://localhost:5173> |
| الـ API | <http://localhost:8000> |
| Swagger | <http://localhost:8000/docs> |
| تقرير السلامة | <http://localhost:8000/api/v1/system/health> |

المتطلبات: Docker Engine 24+ مع Compose v2، وذاكرة ≥ 6 GB، و`curl`، و`openssl`.

### تشغيل يدوي بـ Docker Compose

```bash
git clone https://github.com/maar711/sime-soc-platform.git
cd sime-soc-platform

cp .env.example .env
# ⚠️ عدّل SOC_SECRET_KEY وJWT_SECRET_KEY وPOSTGRES_PASSWORD
#    توليد قيمة: openssl rand -hex 32

docker compose --env-file .env \
  -f docker/docker-compose.yml \
  -f docker/docker-compose.linux.yml \
  --profile core --profile app up -d --build

# ① التهجيرات (الرأس الحالي 0016)
docker compose --env-file .env \
  -f docker/docker-compose.yml -f docker/docker-compose.linux.yml \
  --profile app exec api bash -lc "cd /app/backend && alembic upgrade head"

# ② أعد تشغيل الـ API كي يبذر الأدوار والصلاحيات
docker compose --env-file .env \
  -f docker/docker-compose.yml -f docker/docker-compose.linux.yml \
  --profile core --profile app restart api

# ③ أول مسؤول — تُطبع كلمة السر مرة واحدة
docker compose --env-file .env \
  -f docker/docker-compose.yml -f docker/docker-compose.linux.yml \
  --profile app exec api python -m app.cli create-user \
  --username admin --email admin@example.com --generate
```

> أضف `--profile collectors` لتشغيل حاويات `syslog-ng` و`filebeat` إلى جانب المنصة.

### Windows

نفس أوامر Docker Compose أعلاه تعمل على Docker Desktop. إن كان لديك PostgreSQL محلي على المنفذ 5432، شغّل بدون ملف `docker-compose.linux.yml` واضبط `POSTGRES_HOST` في `.env` على `host.docker.internal`.

لتشغيل المنصة **مع مستقبل Syslog الأصلي** بأمر واحد:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run-soc.ps1 -OpenBrowser
```

ولتثبيت مستقبل Syslog الأصلي كي يبدأ تلقائياً عند تسجيل الدخول (جمع مستمر دون تدخل):

```powershell
python scripts\native_syslog_collector.py --install-startup
```

> لفتح منافذ Syslog والوكيل في جدار حماية Windows شغّل مرة واحدة من PowerShell كمسؤول:
> `.\scripts\enable-soc-ingest-firewall.ps1`

### وكيل الأجهزة (Endpoint Agent)

لجمع سجلات أي جهاز Windows أو Linux داخل الشبكة بلا Wazuh أو Filebeat:

```bash
# على الخادم: شغّل خدمة استقبال الوكلاء
docker compose --env-file ../.env -f docker/docker-compose.yml --profile core --profile app up -d api agent-ingest
```

```powershell
# على جهاز Windows (PowerShell كمسؤول)
powershell -ExecutionPolicy Bypass -File .\agent\install\install-windows.ps1
```

```bash
# على جهاز Linux
sudo bash agent/install/install-linux.sh
```

الوكيل يكتشف الخادم على الشبكة المحلية، ينضم تلقائياً، ويحصل على رمز خاص بجهازه، ويسجّل نفسه ومصادره في **صحة المصادر**، ويستخدم نقاط تفتيش لا تتقدّم إلا بعد تأكيد الخادم. الدليل الكامل: [`agent/README.md`](agent/README.md).

#### تثبيت الوكيل من GitHub Releases

الحِزم تُنشَر في: <https://github.com/maar711/sime-soc-platform/releases/latest> (الإصدار `v1.1.0`).

Windows (PowerShell كمسؤول) — مثبّت EXE مباشر:

```powershell
$u = 'https://github.com/maar711/sime-soc-platform/releases/download/v1.1.0'
$exe = Join-Path $env:TEMP 'SIME-Agent-Setup.exe'
Invoke-WebRequest "$u/SIME-Agent-Setup.exe" -OutFile $exe -UseBasicParsing
Start-Process -FilePath $exe -ArgumentList '--server http://<SERVER_IP>:8081 --yes' -Wait
```

Linux / Ubuntu:

```bash
curl -fsSL -o /tmp/sime-agent-linux.tar.gz \
  https://github.com/maar711/sime-soc-platform/releases/download/v1.1.0/sime-agent-linux.tar.gz
tar -xzf /tmp/sime-agent-linux.tar.gz -C /tmp
sudo bash /tmp/sime-agent/install/install-linux.sh --server http://<SERVER_IP>:8081 --no-ui
```

ملف Python موحّد (أي نظام مع Python 3.9+):

```bash
curl -fsSL -o /tmp/sime-agent.pyz \
  https://github.com/maar711/sime-soc-platform/releases/download/v1.1.0/sime-agent.pyz
sudo python3 /tmp/sime-agent.pyz --server http://<SERVER_IP>:8081 --yes
```

استبدل `<SERVER_IP>` بعنوان IP لخادم المنصة (منفذ استقبال الوكلاء `8081`). بدائل Windows ZIP والتحقق من SHA-256 وطريقة الشبكة المحلية في [`agent/INSTALL-FROM-GITHUB.md`](agent/INSTALL-FROM-GITHUB.md).

---

## جمع الشبكة والأجهزة (المسار الفعلي)

- **Syslog أصلي:** `python scripts\native_syslog_collector.py` يستمع على **514/UDP و601/TCP** ويحفظ IP الجهاز الحقيقي، ويُرسل إلى `agent-ingest:8081`. على Docker Desktop تتحول بعض السجلات القادمة عبر الحاويات إلى `172.x`، لذلك يُفضّل المستقبل الأصلي للأجهزة الفعلية.
- **syslog-ng + Filebeat:** ضمن بروفايل `collectors`؛ يكتب `syslog-ng` ملفات في مجلد مشترك يقرؤها `syslog_bridge` في الـ API وFilebeat.
- **اكتشاف LAN:** `python scripts\lan_discovery.py --cidr 192.168.200.0/23` يعرض IP وMAC والمنافذ المفتوحة ونوع الجهاز (النتيجة في `assets/lan-discovery.json` المستبعد من Git).
- **مستشعرات الشبكة:** انشر Zeek وSuricata على جهاز/VM مستقل متصل بـ SPAN/TAP أو مرآة منفذ، وأرسل سجلات `Zeek JSON` و`Suricata EVE JSON` إلى المنصة عبر SIME Agent أو `/ingest/raw/batch`. الدليل الكامل: [`docs/NETWORK-SENSOR-ONBOARDING.md`](docs/NETWORK-SENSOR-ONBOARDING.md).
- **أجهزة الشبكة والجدران:** دليل الإعداد لـ MikroTik وCisco وFortiGate وOPNsense وHP ProCurve وLinux وWindows: [`docs/NETWORK-DEVICE-ONBOARDING.md`](docs/NETWORK-DEVICE-ONBOARDING.md).
- **Windows:** الوكيل يجمع Firewall/DNS/DHCP/VPN/EventLog؛ قراءة `Security` Event Log تحتاج تشغيل `scripts\onboard-soc-agent.ps1` من PowerShell كمسؤول.

> الأجهزة لا ترسل سجلاتها تلقائياً؛ يجب ضبط Remote Syslog عليها إلى عنوان المنصة على `514/UDP` أو `601/TCP`. الاكتشاف يخبرك بالأجهزة الموجودة ومنافذها، والإعداد يفعّل الجمع.

## بنية المستودع

```
soc-platform/
├── backend/           خدمة FastAPI + وحدات المجال (query, rules, normalization, ingestion, handoff, ...)
│   ├── app/           الكود (168 ملف Python، نحو 44 ألف سطر)
│   ├── migrations/    ترحيلات Alembic (الرأس 0016)
│   └── tests/         1,550 اختبار وحدة + 69 اختبار تكامل
├── agent/             وكيل Windows/Linux + خدمة استقبال الوكلاء
├── frontend/          لوحة React/TypeScript/Vite (19 صفحة)
├── normalization/     تعيينات ECS (12 ملفاً بما فيها zeek.yml وsuricata.yml)
├── collectors/        إعدادات الجمع — syslog-ng، filebeat، winlogbeat، wazuh-agent
├── parsers/           مفكّكات الترميز (Wazuh)
├── rules/             ملفات قواعد Wazuh والقواعد المدمجة (DEFAULT_RULES)
├── schemas/           JSON Schema لعقود الحدث الخام والموحد والتسليم والتنبيه
├── ops/               قوالب فهارس Elasticsearch وسياسات ILM وجسر Postgres
├── docs/              الأدلة، التقارير الأمنية، الخرائط، الصور، وملف اتفاقية التبادل (Word)
├── reports/           تقارير إثبات الجمع والتكامل وإدارة القواعد
├── scripts/           التثبيت، Syslog الأصلي، اكتشاف الشبكة، فحص الأمان، والتشغيل
├── docker/            تنسيق الخدمات + جدول المنافذ + بروفايل Linux
├── deployment/        فحص ونشر ونسخ احتياطي/استعادة
└── .github/workflows/ CI + نشر صور GHCR
```

**قاعدة الاعتمادية:** `api → modules → core`. لا استيراد عكسي — منعاً لدورات الاعتماد.

## الوثائق

| الوثيقة | المحتوى |
|---|---|
| [ARCHITECTURE.md](documentation/ARCHITECTURE.md) | المعمارية الكاملة — 19 قسماً |
| [ROADMAP.md](documentation/ROADMAP.md) | 117 مهمة في 13 مرحلة + مصفوفة تغطية الـ 21 مطلباً |
| [docs/RULES-MANAGEMENT.md](docs/RULES-MANAGEMENT.md) | دليل إدارة قواعد الكشف وAPI والصلاحيات والاختبار |
| [docs/NETWORK-SENSOR-ONBOARDING.md](docs/NETWORK-SENSOR-ONBOARDING.md) | نشر وربط Zeek وSuricata وضبط الإرسال والتطبيع |
| [docs/NETWORK-DEVICE-ONBOARDING.md](docs/NETWORK-DEVICE-ONBOARDING.md) | إعداد أجهزة الشبكة والجدران وLinux وWindows |
| [docs/requirements-verification.md](docs/requirements-verification.md) | التحقق النهائي من الأهداف الـ 21 |
| [docs/security-review.md](docs/security-review.md) | المراجعة الأمنية والتحصين |
| [docs/security-test-report.md](docs/security-test-report.md) | نتائج اختبار الحماية الحي |
| [docs/access-control.md](docs/access-control.md) | مفاتيح API ونطاق بيانات الأصول |
| [docs/handoff-webhook.md](docs/handoff-webhook.md) | عقد التسليم والتوقيع |
| [docs/اتفاقية_تبادل_البيانات_الموحدة_v1.0.docx](docs/اتفاقية_تبادل_البيانات_الموحدة_v1.0.docx) | عقد التبادل الموحّد بصيغة Word للمشروعين 2 و3 |
| [reports/source-collection-e2e-2026-12-20.md](reports/source-collection-e2e-2026-12-20.md) | إثبات الاختبار الحي لجمع المصادر من عدة أجهزة |
| [reports/combined-zeek-suricata-syslog-2026-12-20.md](reports/combined-zeek-suricata-syslog-2026-12-20.md) | إثبات التشغيل المشترك لـ Zeek وSuricata وSyslog |
| [reports/rules-management-2026-12-23.md](reports/rules-management-2026-12-23.md) | إثبات إدارة القواعد والتحقق الحي |
| [docker/README.md](docker/README.md) · [docker/PORTS.md](docker/PORTS.md) | البروفايلات، الموارد، والمنافذ |
| [backend/README.md](backend/README.md) · [frontend/README.md](frontend/README.md) | تفاصيل الخادم والواجهة |

## الأمان

- **الأسرار لا تُودَع:** `.env` و`CREDENTIALS.md` و`backups/` مستبعدة، و`.env.example` هو المرجع.
- **كلمات السر:** Argon2id، وسياسة تعقيد، وقفل بعد المحاولات الفاشلة.
- **الجلسات:** JWT قصير العمر + Refresh قابل للإبطال، وتخزين آمن.
- **الـ API:** CSRF، CORS مقيّد، Rate limiting، حدّ لحجم الطلب، وترويسات أمان.
- **الصلاحيات:** 7 أدوار وRBAC على مستوى المسار والعملية، ومفاتيح API بنطاقات صلاحيات.
- **التدقيق:** سجل غير قابل للتعديل لكل عملية حسّاسة + تدقيق الدخول.
- **الشبكة:** المنافذ الإدارية مربوطة على `127.0.0.1` فقط، وشبكات التخزين داخلية.

## الاختبارات

```bash
# الخادم — اختبارات الوحدة (1,550)
cd backend
python -m pytest -m unit -q

# الخادم — اختبارات التكامل (69، تحتاج الخدمات)
python -m pytest -m integration -q

# الخادم — lint والأنواع
ruff check app tests
mypy app

# الواجهة
cd ../frontend
npm test
npm run typecheck
npm run lint
npm run build
```

## الحالة

**المشروع مكتمل — 21/21 هدفاً متحققاً.**

| المكوّن | الحالة |
|---|---|
| هيكل المستودع، الإعدادات، Docker، قاعدة البيانات، الواجهة | مكتمل |
| الجمع، الفك، التوحيد، الجودة، البحث، التنبيهات، الأصول، المصادر، التسليم | مكتمل |
| المصادقة، RBAC، التدقيق، التقارير، النسخ الاحتياطي | مكتمل |
| مفاتيح API بنطاقات صلاحيات + إبطال فوري | مكتمل |
| مجموعات الأصول ونطاق بيانات الأدوار (منع IDOR) | مكتمل |
| سلسلة `prev_hash` للتحقق من سلامة السجل الخام | مكتمل |
| محرك الاستعلام SPL وصفحة البحث | مكتمل |
| دعم Zeek وSuricata وتطبيعهما كمصدرين شبكيين | مكتمل |
| صفحة وAPI إدارة قواعد الكشف (CRUD، اختبار، إعادة ضبط، تدقيق) | مكتمل |
| Syslog الأصلي (514/601) ومسار syslog-ng | مكتمل ومُختبر |
| تحصين تخطيط الواجهات واستجابتها | مكتمل |
| نشر صور Linux وGHCR | مكتمل عبر GitHub Actions |

خارطة التنفيذ الكاملة: [documentation/ROADMAP.md](documentation/ROADMAP.md).

## ما تفعله وما لا تفعله

| تفعل | لا تفعل |
|---|---|
| تجمع من 9 عائلات سجلات + مستشعرات شبكة في مسار واحد | لا تحلّل وتربط بين الأحداث — **المشروع 2** |
| توحّد كل شيء في مخطط ECS واحد وتفهرس مركزياً | لا تستجيب ولا تعالج الحوادث — **المشروع 3** |
| توفّر بحثاً حقيقياً بلغة SPL وقواعد كشف قابلة للإدارة | لا تطبّق تعلّماً آلياً ولا كشف شذوذ |
| تولّد التنبيه الأولي وتدير دورة حياته وFP | لا تحجب ولا تعالج ذاتياً |
| تستقبل سجلات Zeek/Suricata وتوحدها وتعرضها | لا تلتقط حزم الشبكة بنفسها — تحتاج مستشعر SPAN/TAP |
| تسلّم الحدث الموحّد والتنبيه آلياً بتوقيع HMAC | Kafka خارج النطاق الحالي (نقطة تسليم معرّفة) |

## خارج النطاق

AI/ML · UEBA · الاستجابة الآلية · SOAR · الحجب التلقائي · المعالجة الذاتية · Kafka
— لكل بند منها **نقطة تسليم مُعرَّفة** في هذا المشروع، فالاستبعاد تصميمي لا نقص.

## الفريق

**كلية علوم الحاسوب وتقنية المعلومات — جامعة صنعاء**

| الاسم |
|---|
| Mamdouh Abdulhakeem Ali Aamer |
| Ahmed Ali Mosaad Ahmed Al-Masmari |
| Ali Murtadha Hussein Ali Al-Qaisi |
| Amin Muhammad Hussein Jahader |
| Mohammed Khaled Ali Hassan Al-Shaiba |

**الإشراف الأكاديمي:** أ.م.د. محمد الجودا · **المشرف المساعد:** أحمد علاو

## الترخيص

مشروع تخرّج أكاديمي. المستودع متاح للاطلاع والتعلم؛ إعادة الاستخدام التجاري أو إعادة التوزيع تحتاج إذناً كتابياً من فريق المشروع والجامعة.

<div align="center">
  <sub>بُني بعناية في بيئة SOC معيارية — من أول سجل خام إلى آخر تنبيه مُسلَّم.</sub>
</div>
