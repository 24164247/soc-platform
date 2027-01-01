# تثبيت وكيل SIME من GitHub Releases

الحِزم الرسمية للوكيل تُنشَر في صفحة الإصدارات:

`https://github.com/maar711/sime-soc-platform/releases/latest`

الإصدار الحالي: **v1.1.0** — الملفات المتاحة:

| الملف | الاستخدام |
|---|---|
| `SIME-Agent-Setup.exe` | Windows — مثبّت مستقل بملف واحد (بدون Python) |
| `sime-agent-windows.zip` | Windows — حزمة PowerShell الاحتياطية |
| `sime-agent-linux.tar.gz` | Linux / Ubuntu — حزمة systemd كاملة |
| `sime-agent.pyz` | أي نظام — Python zipapp (يتطلب Python 3.9+) |
| `sha256.txt` | بصمات التحقق SHA-256 |

> استبدل `<SERVER_IP>` بعنوان IP الخاص بمنصة SIME، مثل `192.168.200.3`.
> منفذ استقبال الوكلاء هو `8081`. إذا حذفت `--server` فسيكتشف الوكيل المنصة تلقائياً على الشبكة المحلية، ويمكنك استخدام `--server auto` لإعادة الاكتشاف عند كل تشغيل.

## Windows (PowerShell كمسؤول)

تثبيت مباشر عبر ملف EXE:

```powershell
$u = 'https://github.com/maar711/sime-soc-platform/releases/download/v1.1.0'
$exe = Join-Path $env:TEMP 'SIME-Agent-Setup.exe'
Invoke-WebRequest "$u/SIME-Agent-Setup.exe" -OutFile $exe -UseBasicParsing
Start-Process -FilePath $exe -ArgumentList '--server http://<SERVER_IP>:8081 --yes' -Wait
```

بديل عبر حزمة ZIP:

```powershell
$u = 'https://github.com/maar711/sime-soc-platform/releases/download/v1.1.0'
$zip = Join-Path $env:TEMP 'sime-agent-windows.zip'
$dir = Join-Path $env:TEMP 'sime-agent'
Invoke-WebRequest "$u/sime-agent-windows.zip" -OutFile $zip -UseBasicParsing
Expand-Archive -LiteralPath $zip -DestinationPath $dir -Force
powershell -ExecutionPolicy Bypass -File "$dir\sime-agent\install\install-windows.ps1" -ServerUrl http://<SERVER_IP>:8081
```

## Linux / Ubuntu (Bash)

```bash
curl -fsSL -o /tmp/sime-agent-linux.tar.gz \
  https://github.com/maar711/sime-soc-platform/releases/download/v1.1.0/sime-agent-linux.tar.gz
tar -xzf /tmp/sime-agent-linux.tar.gz -C /tmp
sudo bash /tmp/sime-agent/install/install-linux.sh --server http://<SERVER_IP>:8081 --no-ui
```

أو عبر ملف Python واحد:

```bash
curl -fsSL -o /tmp/sime-agent.pyz \
  https://github.com/maar711/sime-soc-platform/releases/download/v1.1.0/sime-agent.pyz
sudo python3 /tmp/sime-agent.pyz --server http://<SERVER_IP>:8081 --yes
```

## التحقق من سلامة الملفات

Linux:

```bash
curl -fsSLO https://github.com/maar711/sime-soc-platform/releases/download/v1.1.0/sha256.txt
sha256sum -c sha256.txt
```

Windows:

```powershell
$u = 'https://github.com/maar711/sime-soc-platform/releases/download/v1.1.0'
Invoke-WebRequest "$u/sha256.txt" -OutFile .\sha256.txt -UseBasicParsing
Get-FileHash .\SIME-Agent-Setup.exe -Algorithm SHA256 | Format-List
```

## بديل الشبكة المحلية (بدون إنترنت)

من جهاز المنصة شغّل:

```powershell
.\scripts\start-agent-download-server.ps1 -Port 8090 -IngestPort 8081 -OpenFirewall
```

ثم من الأجهزة الطرفية:

```powershell
# Windows
irm http://<SERVER_IP>:8090/install.ps1 | iex
```

```bash
# Linux
curl -fsSL http://<SERVER_IP>:8090/install.sh | sudo bash
```

للمزيد من الإعدادات والدليل الكامل راجع [`agent/README.md`](README.md).
