# إثبات حيّ: جمع الأحداث من المصادر السبعة

**وقت التوليد:** 2026-12-13 20:21:08 UTC

> تقرير مُولَّد مباشرة من قاعدة بيانات المنصة العاملة (`normalized_events` و`raw_events`).

## الملخّص

- المصادر السبعة المطلوبة: **7/7** مصدراً لها أحداث موحّدة.
- إجمالي الأحداث الموحّدة: **57,306** — وآخر 24 ساعة: **45,685**.
- إجمالي السجلات الخام المحفوظة: **57,049**.

## جدول التغطية

| المصدر | النوع | أحداث موحّدة | آخر 24 ساعة | سجلات خام | آخر حدث | نوع الحدث | الخطورة | المضيف |
|---|---|---:|---:|---:|---|---|---|---|
| Windows Event Logs | مطلوب | 55,849 | 45,411 | 55,630 | 2026-12-13 20:20:02 UTC | logon_failed / failure | medium (8) | DESKTOP-SP4OM91 |
| Linux Syslog / auditd | مطلوب | 77 | 15 | 76 | 2026-12-13 18:23:18 UTC | authentication_failure / failure | medium (7) | linux.collector.local |
| Firewall logs | مطلوب | 591 | 154 | 590 | 2026-12-13 18:23:21 UTC | firewall_rule / failure | medium (7) | fortigate-fw01 |
| Web server logs | مطلوب | 88 | 17 | 87 | 2026-12-13 18:23:25 UTC | sqli_attempt / failure | high (10) | web_server.collector.local |
| DNS logs | مطلوب | 27 | 9 | 27 | 2026-12-13 20:20:44 UTC | dns_resolution_failed / failure | low (6) | dns.collector.local |
| DHCP logs | مطلوب | 94 | 36 | 94 | 2026-12-13 18:23:28 UTC | dhcp_assignment_failed / failure | medium (7) | dhcp.collector.local |
| VPN logs | مطلوب | 36 | 10 | 36 | 2026-12-13 18:23:30 UTC | vpn_session_failed / failure | medium (8) | vpn.collector.local |
| Network devices (Syslog) | إضافي | 108 | 32 | 107 | 2026-12-13 18:23:20 UTC | logon_success / success | low (4) | network_device.collector.local |
| Application logs | إضافي | 436 | 1 | 402 | 2026-12-12 20:23:26 UTC | rate_limit / unknown | low (6) | soc-backend-app |

## عيّنات فعلية لكل مصدر

### Windows Event Logs (`windows`)

- `evt-4a5fc6b50b6f58be80707146a42faa51` — 2026-12-05 17:45:37 UTC — نوع: `logon_failed` — نتيجة: `failure` — خطورة: `medium` (8)
  - المضيف: `DESKTOP-SP4OM91` — المصدر: `—` — IP: `192.168.200.50`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `{"EventID":4625,"Channel":"Security","Timestamp":"2026-12-05T17:45:37.1984108Z","Source_IP":"192.168.200.50","LogonType":3,"Computer":"DESKTOP-SP4OM91","TargetUserName":"admin"}`
- `evt-1cb461eb97195e26900df9e96bf73545` — 2026-12-03 19:53:15 UTC — نوع: `logon_success` — نتيجة: `success` — خطورة: `low` (6)
  - المضيف: `WIN-SRV01.soc.local` — المصدر: `—` — IP: `192.168.200.122`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `{"EventID": 4624, "Computer": "WIN-SRV01.soc.local", "TargetUserName": "secops", "Source_IP": "192.168.200.122", "Timestamp": "2026-12-03T19:53:15.044075+00:00", "Channel": "Secur…`
- `evt-08407fc36c735437b708536980da7f08` — 2026-12-03 19:53:15 UTC — نوع: `user_account_created` — نتيجة: `success` — خطورة: `medium` (9)
  - المضيف: `DC01.soc.local` — المصدر: `—` — IP: `—`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `{"EventID": 4720, "Computer": "DC01.soc.local", "SamAccountName": "backdoor_user", "SubjectUserName": "admin", "Timestamp": "2026-12-03T19:53:15.044075+00:00", "Channel": "Securit…`

### Linux Syslog / auditd (`linux`)

- `evt-9e13f9536ff05d6abcaafab2cdc1e284` — 2026-12-13 18:23:15 UTC — نوع: `authentication_failure` — نتيجة: `failure` — خطورة: `medium` (7)
  - المضيف: `linux.collector.local` — المصدر: `—` — IP: `203.0.113.44`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `Mar 22 09:14:05 srv-linux-01 sshd[2211]: Failed password for a.ali from 203.0.113.44 port 51238 ssh2`
- `evt-3b7d048062405d19ac84e9b787874531` — 2026-12-13 18:23:15 UTC — نوع: `authentication_failure` — نتيجة: `failure` — خطورة: `medium` (8)
  - المضيف: `linux.collector.local` — المصدر: `—` — IP: `203.0.113.44`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `Mar 22 09:14:01 srv-linux-01 sshd[2211]: Failed password for invalid user admin from 203.0.113.44 port 51234 ssh2`
- `evt-75ee75c4be7e539e938fa7694255c073` — 2026-12-05 20:17:01 UTC — نوع: `authentication_failure` — نتيجة: `failure` — خطورة: `medium` (7)
  - المضيف: `linux.collector.local` — المصدر: `—` — IP: `203.0.113.44`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `Mar 22 09:14:05 srv-linux-01 sshd[2211]: Failed password for a.ali from 203.0.113.44 port 51238 ssh2`

### Firewall logs (`firewall`)

- `evt-2824984320d358c19db40b01d628c089` — 2026-12-03 19:53:15 UTC — نوع: `firewall_rule` — نتيجة: `failure` — خطورة: `medium` (7)
  - المضيف: `fortigate-fw01` — المصدر: `—` — IP: `192.168.200.188`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `101`
  - الرسالة: `devname="FW-CORE01" logid="0000000013" type="traffic" action="deny" srcip=192.168.200.188 srcport=44123 dstip=192.168.200.122 dstport=445 dstintf="internal" proto=6 policyid=101`
- `evt-649aa09ec88953c6ab2a65ac02d241fb` — 2026-12-03 17:43:36 UTC — نوع: `firewall_rule` — نتيجة: `failure` — خطورة: `medium` (7)
  - المضيف: `firewall.collector.local` — المصدر: `—` — IP: `192.168.200.188`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `101`
  - الرسالة: `devname="FW-CORE01" logid="0000000013" type="traffic" action="deny" srcip=192.168.200.188 srcport=44123 dstip=192.168.200.122 dstport=445 dstintf="internal" proto=6 policyid=101`
- `evt-b4774875f6d35654983dec0b031b59b2` — 2026-12-03 17:03:57 UTC — نوع: `firewall_rule` — نتيجة: `failure` — خطورة: `medium` (7)
  - المضيف: `firewall.collector.local` — المصدر: `—` — IP: `192.168.200.188`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `101`
  - الرسالة: `devname="FW-CORE01" logid="0000000013" type="traffic" action="deny" srcip=192.168.200.188 srcport=44123 dstip=192.168.200.122 dstport=445 dstintf="internal" proto=6 policyid=101`

### Web server logs (`web_server`)

- `evt-73f7f1b622125634bc124e9ab30040f2` — 2026-12-13 18:23:25 UTC — نوع: `sqli_attempt` — نتيجة: `failure` — خطورة: `high` (10)
  - المضيف: `web_server.collector.local` — المصدر: `—` — IP: `—`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `2026/03/22 09:15:00 [error] 12345#0: *43 connection timed out while connecting to 10.10.20.23:5432, client: 203.0.113.44, server: web-01, upstream: "postgresql://10.10.20.23:5432"…`
- `evt-730d4b906d455fe6b6fc10ab3c72ed95` — 2026-12-13 18:23:25 UTC — نوع: `sqli_attempt` — نتيجة: `failure` — خطورة: `high` (10)
  - المضيف: `web_server.collector.local` — المصدر: `—` — IP: `—`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `2026/03/22 09:14:05 [error] 12345#0: *42 open() "/var/www/html/secrets.txt" failed (2: No such file or directory), client: 203.0.113.44, server: web-01, request: "GET /secrets.txt…`
- `evt-f96d13cd9d5d5dac83a3a0633bd12187` — 2026-12-05 20:17:08 UTC — نوع: `sqli_attempt` — نتيجة: `failure` — خطورة: `high` (10)
  - المضيف: `web_server.collector.local` — المصدر: `—` — IP: `—`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `2026/03/22 09:15:00 [error] 12345#0: *43 connection timed out while connecting to 10.10.20.23:5432, client: 203.0.113.44, server: web-01, upstream: "postgresql://10.10.20.23:5432"…`

### DNS logs (`dns`)

- `evt-d55ece2201955142b0f2cd32aad7cb73` — 2026-12-13 18:23:27 UTC — نوع: `dns_resolution_failed` — نتيجة: `failure` — خطورة: `low` (6)
  - المضيف: `dns.collector.local` — المصدر: `—` — IP: `192.168.101.52`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `25-Nov-2026 21:05:03.400 client 192.168.101.52#53644 (missing.soc.local): query failed (NXDOMAIN) resolving 'missing.soc.local/A/IN'`
- `evt-0f649cdd48be52158ce096f0d59a6b17` — 2026-12-13 18:23:27 UTC — نوع: `dns_resolution_failed` — نتيجة: `failure` — خطورة: `low` (6)
  - المضيف: `dns.collector.local` — المصدر: `—` — IP: `192.168.101.50`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `25-Nov-2026 21:05:01.200 client 192.168.101.50#53212 (bad.example): query failed (SERVFAIL) resolving 'bad.example/A/IN': 8.8.8.8#53`
- `evt-1847ef6252db542fbac8f7f8e490f2d4` — 2026-12-05 20:17:10 UTC — نوع: `dns_resolution_failed` — نتيجة: `failure` — خطورة: `low` (6)
  - المضيف: `dns.collector.local` — المصدر: `—` — IP: `192.168.101.52`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `25-Nov-2026 21:05:03.400 client 192.168.101.52#53644 (missing.soc.local): query failed (NXDOMAIN) resolving 'missing.soc.local/A/IN'`

### DHCP logs (`dhcp`)

- `evt-e87a4929d0c855989d42efdde4e15dda` — 2026-12-13 18:23:28 UTC — نوع: `dhcp_assignment_failed` — نتيجة: `failure` — خطورة: `medium` (7)
  - المضيف: `dhcp.collector.local` — المصدر: `—` — IP: `—`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `2026-11-25 21:05:01.200 WARN DHCP4_LEASE_DECLINED address 192.168.101.61 hwaddr 00:11:22:33:44:89`
- `evt-b65485925c9854d2ad7a36c864f7ba3f` — 2026-12-13 18:23:28 UTC — نوع: `dhcp_assignment_failed` — نتيجة: `failure` — خطورة: `medium` (7)
  - المضيف: `dhcp.collector.local` — المصدر: `—` — IP: `—`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `Nov 25 21:05:03 dhcpd[1234]: DHCPDECLINE of 192.168.101.78 from 00:11:22:33:44:77 via eth0`
- `evt-4d95fe6c801a595ca817ab5b4bac0ed7` — 2026-12-13 18:23:28 UTC — نوع: `dhcp_assignment_failed` — نتيجة: `failure` — خطورة: `medium` (7)
  - المضيف: `dhcp.collector.local` — المصدر: `—` — IP: `—`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `Nov 25 21:05:02 dhcpd[1234]: DHCPNAK on 192.168.101.77 to 00:11:22:33:44:66 via eth0`

### VPN logs (`vpn`)

- `evt-d2dc4e1b229450eb80b4feb526b98ef8` — 2026-12-13 18:23:30 UTC — نوع: `vpn_session_failed` — نتيجة: `failure` — خطورة: `medium` (8)
  - المضيف: `vpn.collector.local` — المصدر: `—` — IP: `—`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `Nov 25 21:05:03 vpn01 charon[200]: 13[IKE]: peer authentication failed`
- `evt-c1ad185581a7524d87cbd8e44aae3d01` — 2026-12-13 18:23:30 UTC — نوع: `vpn_session_failed` — نتيجة: `failure` — خطورة: `medium` (8)
  - المضيف: `vpn.collector.local` — المصدر: `—` — IP: `—`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `Nov 25 21:05:01 vpn01 charon[200]: 11[IKE]: IKE_SA failed, no proposal chosen`
- `evt-e0d60781f014541887ff0699d3dffa4c` — 2026-12-13 18:23:29 UTC — نوع: `vpn_session_failed` — نتيجة: `failure` — خطورة: `medium` (8)
  - المضيف: `vpn.collector.local` — المصدر: `—` — IP: `—`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `Nov 25 21:05:02 vpn01 openvpn[1234]: 10.0.0.7:52346 TLS Error: TLS handshake failed`

### Network devices (Syslog) (`network_device`)

- `evt-e7ce89658b515e69a51cbd2f5340be74` — 2026-12-13 18:23:20 UTC — نوع: `logon_success` — نتيجة: `success` — خطورة: `low` (4)
  - المضيف: `network_device.collector.local` — المصدر: `—` — IP: `10.10.0.7`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `Mar 22 09:18:30 pfSense sshd[22100]: Accepted password for admin from 10.10.0.7 port 57310 ssh2`
- `evt-4bb3dabbbbb0569cbfd332e7a160fef2` — 2026-12-13 18:23:19 UTC — نوع: `authentication_failure` — نتيجة: `failure` — خطورة: `medium` (8)
  - المضيف: `network_device.collector.local` — المصدر: `—` — IP: `203.0.113.44`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `Mar 22 09:16:40 pfSense sshd[22001]: Failed password for admin from 203.0.113.44 port 57221 ssh2`
- `evt-0a1005320a2f5b41b16ea31f2c7df3f7` — 2026-12-13 13:26:31 UTC — نوع: `authentication_failure` — نتيجة: `failure` — خطورة: `medium` (8)
  - المضيف: `syslog` — المصدر: `syslog` — IP: `192.168.20.44`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `2026-11-20T22:40:48+00:00 172.22.0.1 1 2026-11-21T00:50:00Z 192.168.20.20 sshd[7800] - - - Failed password for invalid user vm_acceptance from 192.168.20.44 port 54324 ssh2`

### Application logs (`application`)

- `evt-50c174e3e1585fb98f833b3632133a7d` — 2026-12-03 19:53:15 UTC — نوع: `rate_limit` — نتيجة: `unknown` — خطورة: `low` (6)
  - المضيف: `soc-backend-app` — المصدر: `—` — IP: `192.168.200.199`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `{"timestamp": "2026-12-03T19:53:15.044075+00:00", "level": "WARN", "logger": "soc.audit", "message": "Rate limit threshold reached for endpoint /api/v1/search", "user": "anonymous…`
- `evt-37bfd30076a553deae835b14b0181b87` — 2026-12-03 03:14:36 UTC — نوع: `rate_limit` — نتيجة: `unknown` — خطورة: `low` (6)
  - المضيف: `soc-backend-app` — المصدر: `—` — IP: `192.168.200.199`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `{"timestamp": "2026-12-03T03:14:36.344051+00:00", "level": "WARN", "logger": "soc.audit", "message": "Rate limit threshold reached for endpoint /api/v1/search", "user": "anonymous…`
- `evt-3f09ca2b9f2e5edda805cc6bd90c013d` — 2026-11-26 18:00:21 UTC — نوع: `rate_limit` — نتيجة: `unknown` — خطورة: `low` (6)
  - المضيف: `soc-backend-app` — المصدر: `—` — IP: `192.168.200.199`
  - الجودة: `complete` — المُحلِّل: `—` — القاعدة: `—`
  - الرسالة: `{"timestamp": "2026-11-26T18:00:21.973008+00:00", "level": "WARN", "logger": "soc.audit", "message": "Rate limit threshold reached for endpoint /api/v1/search", "user": "anonymous…`

## تغطية التنبيهات

| المصدر | القاعدة | التنبيه | الشدة | المستوى | الحالة | آخر ظهور |
|---|---|---|---|---|---|---|
| Linux Syslog / auditd | `100001` | محاولة تخمين كلمة سر SSH | high | 8 | new | 2026-12-13 18:24:32 UTC |
| Firewall logs | `100003` | رفض جدار الحماية | medium | 7 | new | 2026-12-03 19:53:33 UTC |
| Firewall logs | `100003` | رفض جدار الحماية | medium | 7 | new | 2026-12-03 17:43:53 UTC |
| Web server logs | `100004` | محاولة حقن SQL | critical | 10 | new | 2026-12-13 18:24:57 UTC |
| Web server logs | `100004` | محاولة حقن SQL | critical | 10 | closed | 2026-12-05 20:17:27 UTC |
| DNS logs | `100008` | فشل تحليل DNS | medium | 7 | new | 2026-12-11 20:36:56 UTC |
| DNS logs | `100008` | فشل تحليل DNS | medium | 7 | new | 2026-12-09 08:54:36 UTC |
| DHCP logs | `100009` | فشل تخصيص عنوان DHCP | high | 8 | new | 2026-12-13 18:24:59 UTC |
| DHCP logs | `100009` | فشل تخصيص عنوان DHCP | high | 8 | new | 2026-12-07 17:34:15 UTC |
| VPN logs | `100010` | فشل جلسة VPN | high | 9 | new | 2026-12-13 18:25:00 UTC |
| VPN logs | `100010` | فشل جلسة VPN | high | 9 | closed | 2026-12-07 17:34:12 UTC |
| Network devices (Syslog) | `100001` | محاولة تخمين كلمة سر SSH | high | 8 | new | 2026-12-13 13:29:42 UTC |
| Network devices (Syslog) | `100003` | رفض جدار الحماية | medium | 7 | new | 2026-12-07 17:34:18 UTC |
