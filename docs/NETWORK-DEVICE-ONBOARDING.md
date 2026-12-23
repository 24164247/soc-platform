# توصيل أجهزة الشبكة إلى منصة جمع السجلات

## 1. الحقائق التي كانت تمنع الجمع

| المشكلة | الأثر | الإصلاح في هذه النسخة |
|---|---|---|
| كانت المنصة تستقبل Syslog في `syslog-ng` ثم `Filebeat` إلى Elasticsearch فقط | لا تظهر سجلات الراوتر/الجدار في PostgreSQL ولا في الأحداث الموحّدة ولا في التسليم للمشروع 2 | جسر `syslog_bridge` يقرأ نفس الملفات ويُدخلها إلى خط SIME |
| قالب `syslog-ng` لم يكن يكتب `${SOURCEIP}` | سجلات الشبكة تصل بلا `source.ip` | القالب أصبح: `ISO<TAB>SOURCEIP<TAB>HOST<TAB>MESSAGE` |
| وكيل Windows لا يُرفق IP الجهاز في دفعاته | أحداث الجهاز بلا `source.ip` | `runner` يضيف IP الواجهة الأساسية لكل دفعة |
| لم توجد أداة اكتشاف للأجهزة | لا تُعرف عناوين الأجهزة ولا منافذها المفتوحة | `scripts/lan_discovery.py` |
| الأجهزة لا ترسل سجلات افتراضياً | لا يوجد ما يُجمع | إعداد Remote Syslog أدناه لكل نوع جهاز |

> **قاعدة أساسية:** المنصة لا تستطيع سحب Syslog من جهاز لم يُضبط لإرساله. الاستقبال سلبي بطبيعته؛ الاكتشاف نشط، والجمع يحتاج تفعيلاً على الجهاز.

---

## 2. عنوان المنصة في شبكتك

من الجهاز المضيف (Windows) تم اكتشاف:

```text
IP        : 192.168.200.122
CIDR      : 192.168.200.0/23
Gateway   : 192.168.201.1
Syslog UDP: 514
Syslog TCP: 601
Agent API : 8081
```

استخدم `192.168.200.122` في إعدادات كل جهاز. إن تغيّر عنوان المضيف، ثبّته (DHCP Reservation) أو حدّث إعدادات الأجهزة.

---

## 3. اكتشاف الأجهزة والمنافذ المفتوحة

شغّل من PowerShell **كمسؤول** على المضيف:

```powershell
python scripts\lan_discovery.py --cidr 192.168.200.0/23 --json assets\lan-discovery.json
```

يفحص 510 عنواناً على منافذ شائعة (22, 23, 53, 80, 443, 445, 161, 3389, 8291, 8728, 9100…) ويعرض:

- IP، اسم الجهاز (Reverse DNS)، MAC من ARP.
- المنافذ المفتوحة وتسميتها.
- تخمين نوع الجهاز (MikroTik، Windows، طابعة، ESXi…).
- ملف JSON للأرشفة.

> SNMP (161/UDP) وDHCP (67/UDP) لا يظهران في فحص TCP. أداة الاكتشاف تكتشف الجهاز عبر منافذ أخرى أو ARP.

---

## 4. MikroTik (RouterOS)

من WinBox/SSH (المستخدم `admin`):

```routeros
/system logging action
add name=soc-syslog target=remote remote=192.168.200.122 remote-port=514

/system logging
add topics=info,error,warning,critical,account,firewall action=soc-syslog

# SNMP للاكتشاف والمراقبة
/snmp community
add name=soc-read address=192.168.200.0/23
/snmp
set enabled=yes
```

تحقق:

```routeros
/log print where topics~"soc"
```

---

## 5. Cisco IOS / IOS-XE

```cisco
logging host 192.168.200.122 transport udp port 514
logging trap informational
logging source-interface GigabitEthernet0/0
service timestamps log datetime msec localtime show-timezone

snmp-server community soc-read RO 10
access-list 10 permit 192.168.200.0 0.0.1.255
```

للجدار (ASA/Firepower) أضف فئات: `logging enable`, `logging buffered`, `logging trap`, و`logging host inside 192.168.200.122`.

---

## 6. FortiGate

```fortios
config log syslogd setting
    set status enable
    set server 192.168.200.122
    set port 514
    set facility local7
    set source-ip 192.168.201.1
end

config log syslogd filter
    set severity information
    set forward-traffic enable
    set local-traffic enable
    set multicast-traffic enable
    set sniffer-traffic enable
    set anomaly enable
    set voip enable
end
```

فعّل أيضاً `config log setting` لتسجيل `fwpolicy` و`vpn` و`dns` و`dhcp` إن كانت الخدمات مفعّلة.

---

## 7. OPNsense / pfSense

OPNsense:

1. **System → Settings → Logging → Remote**
   - Enable Remote Logging.
   - Destination: `192.168.200.122:514` (UDP) أو `601` (TCP).
   - تفعيل فئات: Firewall, VPN, DHCP, DNS/Unbound, System.
2. **Services → Unbound DNS → Advanced**: فعّل Query Logging.
3. **Services → DHCPv4 → Logging**: فعّل DHCP Log.
4. **Firewall → Rules**: تأكد أن UDP 514 مسموح من الواجهة الداخلية إلى المضيف.

pfSense: **Status → System Logs → Settings → Remote Logging**.

---

## 8. Linux (rsyslog)

```bash
# /etc/rsyslog.d/50-soc.conf
*.* @@192.168.200.122:601
# أو UDP:
# *.* @192.168.200.122:514
```

```bash
sudo systemctl restart rsyslog
logger -p local0.info "SIME syslog test"
```

للخوادم التي تُشغّل DNS/DHCP/VPN، أضف مسارات ملفاتها إلى وكيل SIME بدلاً من/بجانب Syslog:

```json
{"path":"/var/log/named/query.log","source_type":"dns","source_name":"named"},
{"path":"/var/log/dhcpd.log","source_type":"dhcp","source_name":"dhcpd"},
{"path":"/var/log/openvpn/openvpn.log","source_type":"vpn","source_name":"openvpn"}
```

---

## 9. Windows: EventLog + Firewall + DNS/DHCP/VPN

### 9.0 لماذا Security فارغ؟

قراءة سجل Security تتطلب صلاحية مسؤول. الوكيل الذي يبدأ من جلسة مستخدم عادي لا يستطيع قراءته (يظهر `Attempted to perform an unauthorized operation`). شغّل `scripts\\onboard-soc-agent.ps1` من PowerShell **كمسؤول** مرة واحدة ليُثبَّت الوكيل كخدمة تعمل بـ LocalSystem، ثم أعد تشغيل الوكيل.

### 9.1 تثبيت الوكيل

```powershell
# من PowerShell كمسؤول
.\scripts\onboard-soc-agent.ps1
```

أو للتشغيل من المصدر:

```powershell
.\scripts\start-sime-agent.ps1 -ServerUrl http://192.168.200.122:8081
```

الوكيل يجمع افتراضياً: Security, System, Application, PowerShell, Sysmon (إن وُجد)، Defender, TaskScheduler, WMI، وقنوات Firewall/DNS/DHCP/VPN إن كانت الخدمة موجودة.

### 9.2 تفعيل سجلات Windows المفقودة

```powershell
# كمسؤول
.\scripts\enable-windows-sources.ps1
```

يفعّل:

- `auditpol` لتسجيل الدخول/الخروج/إنشاء العمليات/تغيير السياسة.
- سجل جدار الحماية النصي `pfirewall.log` (الاتصالات المرفوضة/المسموحة).
- تذكير بمسارات DNS/DHCP عند تثبيت الدور.

ثم:

```powershell
.\scripts\start-sime-agent.ps1 -Restart
```

### 9.3 التحقق

```powershell
Get-WinEvent -LogName Security -MaxEvents 3
Get-Content C:\Windows\System32\LogFiles\Firewall\pfirewall.log -Tail 5
```

> لا تظهر قنوات `DNS-Server` أو `DHCP-Server` أو `RemoteAccess` على جهاز لا يشغّل هذه الأدوار. هذا ليس خطأ وكيل؛ لا توجد سجلات أصلاً.

---

## 10. DNS / DHCP على أجهزة الشبكة

- **MikroTik**: `/system logging` topics `dns` و`dhcp` (إن كانت خدماتهما مفعّلة).
- **Cisco**: `logging` يشمل DNS/DHCP إن كانا على الجهاز.
- **Windows Server**: فعّل Debug Logging في DNS Manager، وDHCP Audit Logging؛ ثم الوكيل/المسار يجمعهما.
- **Linux**: bind `querylog`, dnsmasq `log-queries`, kea `loggers`, openvpn `verb 3`.

---

## 10.1 مستمع Syslog الأصلي على Windows (مهم لعنوان المصدر)

Docker Desktop يُحوّل اتصال الجهاز الشبكي إلى عنوان البوابة `172.x`، لذا يصل السجل إلى الحاوية بلا IP الجهاز الحقيقي. لهذا يعمل مستمع Syslog **أصلياً على Windows** على 514/601 ويرسل السجل إلى `agent-ingest` مع `source_ip` الحقيقي.

```powershell
# من PowerShell عادي — يقرأ SIME_AGENT_TOKEN من .env
python scripts\native_syslog_collector.py
```

- السجل: `logs\native-syslog.log`
- الإيقاف: `Ctrl+C`
- التشغيل التلقائي عند تسجيل الدخول:

```powershell
python scripts\native_syslog_collector.py --install-startup
```

- أو كمهمة خدمة (يتطلب PowerShell كمسؤول):

```powershell
python scripts\native_syslog_collector.py --install-task
```

> Docker syslog-ng أصبح على `5514/5603` حتى لا يتعارض مع المستمع الأصلي. أجهزة الشبكة ترسل إلى **514/UDP** أو **601/TCP** على `192.168.200.122`.

---

## 11. التحقق من وصول السجلات إلى SIME

1. أرسل رسالة اختبار من جهاز الشبكة (أو من Linux):

```bash
logger -n 192.168.200.122 -P 514 -p local0.notice "SIME NETWORK TEST"
```

2. راقب الاستقبال:

```powershell
docker logs soc-syslog-ng --tail 20
```

3. تحقق من الجسر (بعد إعادة بناء الصورة):

```powershell
docker logs soc-api --tail 50 | Select-String syslog_bridge
```

4. افتح الواجهة → **مصادر السجلات** أو **الأحداث** وابحث عن:

```text
SIME NETWORK TEST
```

5. يجب أن يحمل الحدث `source.ip = <IP الجهاز>`. إن ظهر بدون IP فراجع أن رسالة الجهاز تحمل ترويسة Syslog صحيحة، وأن `syslog-ng.conf` الجديد مفعّل:

```text
${ISODATE}\t${SOURCEIP}\t${HOST}\t${MSGHDR}${MSG}
```

---

## 12. استكشاف الأخطاء

| العرض | السبب | الحل |
|---|---|---|
| لا تصل أي سجلات | الجهاز لا يرسل | فعّل Remote Syslog واختبر `logger` |
| تصل في `syslog-ng` ولا تظهر في SIME | جسر قديم بلا `syslog-data` mount | أعد بناء `api` وشغّل `docker compose up -d` |
| `source.ip` فارغ | قالب قديم أو رسالة بلا ترويسة | حدّث `syslog-ng.conf` وأعد تشغيل syslog-ng |
| السجلات تظهر كـ `network_device` فقط | لا يوجد أصل بالـ IP ولا كلمات مميزة | أضف الأصل في مخزون الأصول أو أرسل رسالة تحتوي توقيع الجهاز |
| سجلات Windows لا تظهر | الوكيل لا يصل للمنصة | `Test-NetConnection 192.168.200.122 -Port 8081`؛ افتح جدار Windows |
| Security فارغ | Audit Policy معطّلة | `scripts\enable-windows-sources.ps1` |
| Firewall فارغ | `pfirewall.log` معطّل | نفس السكربت |
| DNS/DHCP/VPN فارغة | الدور غير مثبّت على الجهاز | ثبّت الدور أو اجمع من جهاز الخدمة |
| MikroTik لا يرسل | action/logging غير مضاف | أعد أوامر القسم 4 |

---

## 13. قائمة تحقق نهائية

- [ ] `lan_discovery.py` يعرض الراوتر والأجهزة والمنافذ.
- [ ] `Test-NetConnection 192.168.200.122 -Port 514` (UDP لا يُختبر به؛ استخدم `logger`).
- [ ] `logger` تصل إلى `syslog-ng`.
- [ ] الجسر يُنشئ الحدث مع `source.ip`.
- [ ] الوكيل يسجّل نبضة ومصادر في الواجهة.
- [ ] Security/Firewall يظهران بعد تفعيل السياسة.
- [ ] DNS/DHCP/VPN تظهر من الأجهزة التي تشغّل الخدمة.
