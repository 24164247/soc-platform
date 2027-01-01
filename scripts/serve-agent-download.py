#!/usr/bin/env python3
"""LAN HTTP download server for SIME Endpoint Agent installers.

Serves dist/agent/ with a clean Arabic cyber/SOC download portal and dynamic
one-line install commands tailored to the server IP used by each client.

Usage:
    python scripts/serve-agent-download.py
    python scripts/serve-agent-download.py --port 8090 --ingest-port 8081
"""

from __future__ import annotations

import argparse
import html
import http.server
import os
import re
import socket
import subprocess
from pathlib import Path
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DIST_DIR = REPO_ROOT / "dist" / "agent"


def detect_lan_ips() -> list[str]:
    ips: list[str] = []
    if os.name == "nt":
        try:
            out = subprocess.check_output(["ipconfig"], text=True, errors="replace", timeout=5)
            for match in re.findall(r"IPv4 Address[.\s]*:\s*([0-9.]+)", out):
                if not match.startswith(("127.", "169.254.")):
                    ips.append(match)
        except Exception:
            pass
    else:
        try:
            out = subprocess.check_output(["hostname", "-I"], text=True, errors="replace", timeout=5)
            for tok in out.split():
                if "." in tok and not tok.startswith(("127.", "169.254.")):
                    ips.append(tok)
        except Exception:
            pass
    if not ips:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                ips.append(s.getsockname()[0])
        except OSError:
            ips.append("127.0.0.1")
    return list(dict.fromkeys(ips))


def _human_size(size: int) -> str:
    units = ("B", "KB", "MB", "GB")
    value = float(size)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{size} B"


def _file_info(dist_dir: Path, name: str) -> tuple[bool, str]:
    path = dist_dir / name
    if path.is_file():
        return True, _human_size(path.stat().st_size)
    return False, "غير متوفر"


def build_install_ps1(download_base: str, ingest_url: str) -> str:
    return f"""# SIME Endpoint Agent — One-line Windows Installer
$ErrorActionPreference = 'Stop'
$downloadUrl = '{download_base}/SIME-Agent-Setup.exe'
$zipUrl = '{download_base}/sime-agent-windows.zip'
$ingestUrl = '{ingest_url}'
$tempExe = Join-Path $env:TEMP 'SIME-Agent-Setup.exe'

Write-Host '=== SIME Endpoint Agent Installer ===' -ForegroundColor Cyan
Write-Host "Platform ingest : $ingestUrl"
Write-Host "Downloading from: $downloadUrl"

try {{
    Invoke-WebRequest -Uri $downloadUrl -OutFile $tempExe -UseBasicParsing
    Write-Host 'Launching SIME-Agent-Setup.exe (accept UAC prompt if shown)...' -ForegroundColor Green
    Start-Process -FilePath $tempExe -ArgumentList "--server $ingestUrl --yes" -Wait
}} catch {{
    Write-Warning "EXE download/run failed ($($_.Exception.Message)). Falling back to ZIP installer..."
    $tempZip = Join-Path $env:TEMP 'sime-agent-windows.zip'
    $extractDir = Join-Path $env:TEMP 'sime-agent-pkg'
    if (Test-Path $extractDir) {{ Remove-Item $extractDir -Recurse -Force }}
    Invoke-WebRequest -Uri $zipUrl -OutFile $tempZip -UseBasicParsing
    Expand-Archive -LiteralPath $tempZip -DestinationPath $extractDir -Force
    powershell -ExecutionPolicy Bypass -File (Join-Path $extractDir 'sime-agent\\install\\install-windows.ps1') -ServerUrl $ingestUrl
}}
"""


def build_install_sh(download_base: str, ingest_url: str) -> str:
    return f"""#!/usr/bin/env bash
set -euo pipefail
DOWNLOAD_BASE="{download_base}"
INGEST_URL="${{SIME_SERVER_URL:-{ingest_url}}}"
TMP_DIR="$(mktemp -d /tmp/sime-agent-XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [[ "$(id -u)" -ne 0 ]]; then
    echo "Run with sudo: curl -fsSL $DOWNLOAD_BASE/install.sh | sudo bash" >&2
    exit 1
fi

echo "=== SIME Endpoint Agent Installer (Linux) ==="
echo "Downloading from: $DOWNLOAD_BASE/sime-agent-linux.tar.gz"
echo "Platform ingest : $INGEST_URL"

if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$DOWNLOAD_BASE/sime-agent-linux.tar.gz" -o "$TMP_DIR/sime-agent-linux.tar.gz"
elif command -v wget >/dev/null 2>&1; then
    wget -qO "$TMP_DIR/sime-agent-linux.tar.gz" "$DOWNLOAD_BASE/sime-agent-linux.tar.gz"
else
    echo "Need curl or wget installed." >&2
    exit 1
fi

tar -xzf "$TMP_DIR/sime-agent-linux.tar.gz" -C "$TMP_DIR"
bash "$TMP_DIR/sime-agent/install/install-linux.sh" --server "$INGEST_URL" --no-ui
"""


def build_portal_html(
    dist_dir: Path,
    download_base: str,
    ingest_url: str,
    detected_ips: list[str],
    port: int,
    ingest_port: int,
) -> str:
    artifacts = [
        ("SIME-Agent-Setup.exe", "Windows — تطبيق التثبيت المستقل (EXE)", "ملف واحد جاهز يعمل بدون Python، يثبّت نفسه كخدمة SYSTEM ويجمع كل المصادر تلقائياً."),
        ("sime-agent-windows.zip", "Windows — حزمة PowerShell الاحتياطية (ZIP)", "خيار بديل إذا كان الجهاز يحظر ملفات EXE."),
        ("sime-agent-linux.tar.gz", "Linux / Ubuntu — حزمة التثبيت (TAR.GZ)", "تثبيت كخدمة systemd مع تجميع auth/syslog/journald/auditd/firewall/web/dns/dhcp/vpn/db."),
        ("sime-agent.pyz", "ملف موحّد لجميع الأنظمة (Python ZIPAPP)", "ملف واحد يعمل على أي جهاز مثبّت عليه Python 3.9+."),
        ("sha256.txt", "بصمات التحقق SHA-256", "للتحقق من سلامة الملفات بعد التحميل."),
    ]
    cards = []
    for filename, title, desc in artifacts:
        exists, size = _file_info(dist_dir, filename)
        action = (
            f'<a class="btn" href="/{html.escape(filename)}" download>⬇ تحميل ({html.escape(size)})</a>'
            if exists
            else '<span class="badge-miss">غير مبني بعد</span>'
        )
        cards.append(
            f"""<div class="card">
                <div class="card-info">
                    <h3>{html.escape(title)}</h3>
                    <p>{html.escape(desc)}</p>
                    <code>{html.escape(filename)}</code>
                </div>
                <div class="card-action">{action}</div>
            </div>"""
        )

    win_cmd = f"irm {download_base}/install.ps1 | iex"
    win_dl_cmd = f"Invoke-WebRequest {download_base}/SIME-Agent-Setup.exe -OutFile SIME-Agent-Setup.exe; .\\SIME-Agent-Setup.exe --server {ingest_url}"
    linux_cmd = f"curl -fsSL {download_base}/install.sh | sudo bash"
    linux_pyz = f"curl -fsSL {download_base}/sime-agent.pyz -o sime-agent.pyz && sudo python3 sime-agent.pyz --server {ingest_url}"
    ip_chips = " ".join(
        f'<a class="chip" href="http://{html.escape(ip)}:{port}/">http://{html.escape(ip)}:{port}</a>'
        for ip in detected_ips
    )

    return f"""<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>مركز تحميل وكيل SIME</title>
<style>
  :root {{
    --bg: #07101d; --panel: #0d1b2e; --border: #1d3557;
    --accent: #00e5ff; --green: #00e676; --text: #e6f1ff; --muted: #8ea4c2;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; font-family: system-ui, "Segoe UI", Tahoma, sans-serif;
    background: radial-gradient(circle at top, #0f2744 0%, var(--bg) 55%);
    color: var(--text); min-height: 100vh; padding: 32px 16px;
  }}
  .wrap {{ max-width: 960px; margin: 0 auto; }}
  header {{
    border: 1px solid var(--border); background: rgba(13,27,46,.9);
    border-radius: 14px; padding: 24px; margin-bottom: 20px;
    box-shadow: 0 0 30px rgba(0,229,255,.08);
  }}
  h1 {{ margin: 0 0 8px; color: var(--accent); font-size: 26px; }}
  .sub {{ color: var(--muted); margin: 0 0 14px; line-height: 1.6; }}
  .chips {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
  .chip {{
    color: var(--green); border: 1px solid rgba(0,230,118,.35);
    padding: 4px 10px; border-radius: 999px; text-decoration: none;
    font-family: monospace; font-size: 13px; background: rgba(0,230,118,.08);
  }}
  .sources {{
    display: flex; flex-wrap: wrap; gap: 6px; margin-top: 12px;
  }}
  .src {{
    font-size: 12px; padding: 3px 9px; border-radius: 6px;
    background: rgba(0,229,255,.1); border: 1px solid rgba(0,229,255,.25);
    color: #9beeff;
  }}
  .card {{
    display: flex; justify-content: space-between; align-items: center; gap: 16px;
    border: 1px solid var(--border); background: var(--panel);
    border-radius: 12px; padding: 16px 20px; margin-bottom: 12px;
  }}
  .card h3 {{ margin: 0 0 4px; font-size: 16px; }}
  .card p {{ margin: 0 0 6px; color: var(--muted); font-size: 13px; }}
  .card code {{ color: var(--accent); font-size: 12px; }}
  .btn {{
    display: inline-block; white-space: nowrap; text-decoration: none;
    background: linear-gradient(135deg, #00b8d4, #00e5ff); color: #04101d;
    font-weight: 700; padding: 10px 16px; border-radius: 8px; font-size: 13px;
  }}
  .badge-miss {{ color: #ffab40; font-size: 12px; }}
  .box {{
    border: 1px solid var(--border); background: var(--panel);
    border-radius: 12px; padding: 18px 20px; margin-top: 18px;
  }}
  .box h2 {{ margin: 0 0 12px; font-size: 17px; color: var(--accent); }}
  .cmd-label {{ font-size: 13px; color: var(--muted); margin: 10px 0 6px; }}
  .cmd-row {{
    display: flex; gap: 8px; align-items: center;
    background: #050b14; border: 1px solid #1a2f4a; border-radius: 8px; padding: 10px 12px;
  }}
  .cmd-row pre {{
    margin: 0; flex: 1; direction: ltr; text-align: left;
    overflow-x: auto; color: #b9f6ca; font-size: 13px;
  }}
  .copy {{
    background: #142840; color: var(--text); border: 1px solid #2b4d78;
    border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: 12px;
  }}
  .copy:hover {{ border-color: var(--accent); color: var(--accent); }}
  footer {{ text-align: center; color: var(--muted); margin-top: 22px; font-size: 12px; }}
  @media (max-width: 640px) {{ .card {{ flex-direction: column; align-items: flex-start; }} }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>مركز تحميل وتثبيت وكيل SIME</h1>
    <p class="sub">
      مثبّت موحّد يجمع الأحداث من جميع المصادر تلقائياً ويرسلها إلى منصة SOC على
      <code dir="ltr">{html.escape(ingest_url)}</code>
    </p>
    <div class="chips"><span style="color:var(--muted);font-size:13px;">عناوين الشبكة المتاحة:</span> {ip_chips}</div>
    <div class="sources">
      <span class="src">Windows Event Log</span>
      <span class="src">Linux Syslog / journald / auditd</span>
      <span class="src">Firewall</span>
      <span class="src">Web Server (IIS / Nginx / Apache)</span>
      <span class="src">DNS</span>
      <span class="src">DHCP</span>
      <span class="src">VPN</span>
      <span class="src">Application / DB / FIM</span>
    </div>
  </header>

  <section>
    {"".join(cards)}
  </section>

  <section class="box">
    <h2>أوامر التثبيت السريع (أمر واحد)</h2>
    <div class="cmd-label">Windows (PowerShell كمسؤول):</div>
    <div class="cmd-row"><pre id="c1">{html.escape(win_cmd)}</pre><button class="copy" onclick="cp('c1',this)">نسخ</button></div>

    <div class="cmd-label">Windows (تحميل الملف EXE وتشغيله مباشرة):</div>
    <div class="cmd-row"><pre id="c2">{html.escape(win_dl_cmd)}</pre><button class="copy" onclick="cp('c2',this)">نسخ</button></div>

    <div class="cmd-label">Linux / Ubuntu Server (Bash):</div>
    <div class="cmd-row"><pre id="c3">{html.escape(linux_cmd)}</pre><button class="copy" onclick="cp('c3',this)">نسخ</button></div>

    <div class="cmd-label">ملف واحد Python (.pyz):</div>
    <div class="cmd-row"><pre id="c4">{html.escape(linux_pyz)}</pre><button class="copy" onclick="cp('c4',this)">نسخ</button></div>
  </section>

  <footer>SIME Platform • Agent Download Server • Port {port} • Ingest Port {ingest_port}</footer>
</div>
<script>
function cp(id, btn) {{
  const text = document.getElementById(id).textContent;
  navigator.clipboard.writeText(text).then(() => {{
    const old = btn.textContent; btn.textContent = 'تم النسخ';
    setTimeout(() => btn.textContent = old, 1500);
  }});
}}
</script>
</body>
</html>"""


def make_handler(dist_dir: Path, port: int, ingest_port: int, detected_ips: list[str]):
    class AgentDownloadHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(dist_dir), **kwargs)

        def _base_urls(self) -> tuple[str, str]:
            host_header = (self.headers.get("Host") or "").strip()
            hostname = host_header.split(":")[0] if host_header else detected_ips[0]
            if hostname in {"0.0.0.0", ""}:
                hostname = detected_ips[0]
            download_base = f"http://{hostname}:{port}"
            ingest_url = f"http://{hostname}:{ingest_port}"
            return download_base, ingest_url

        def _send_text(self, body: str, content_type: str, filename: str | None = None) -> None:
            data = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            path = unquote(self.path.split("?", 1)[0])
            download_base, ingest_url = self._base_urls()
            if path in {"/", "/index.html"}:
                page = build_portal_html(
                    dist_dir, download_base, ingest_url, detected_ips, port, ingest_port
                )
                self._send_text(page, "text/html; charset=utf-8")
                return
            if path == "/install.ps1":
                self._send_text(
                    build_install_ps1(download_base, ingest_url),
                    "text/plain; charset=utf-8",
                )
                return
            if path == "/install.sh":
                self._send_text(
                    build_install_sh(download_base, ingest_url),
                    "text/x-shellscript; charset=utf-8",
                )
                return
            if path == "/healthz":
                self._send_text('{"status":"ok","service":"sime-agent-download"}', "application/json")
                return
            super().do_GET()

        def log_message(self, fmt: str, *args) -> None:
            print(f"[{self.address_string()}] {fmt % args}")

    return AgentDownloadHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve SIME Endpoint Agent installers on LAN")
    parser.add_argument("--bind", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8090, help="Download server port (default: 8090)")
    parser.add_argument("--ingest-port", type=int, default=8081, help="SIME agent-ingest port (default: 8081)")
    parser.add_argument("--dir", dest="dist_dir", default=str(DEFAULT_DIST_DIR), help="Directory with built installers")
    args = parser.parse_args()

    dist_dir = Path(args.dist_dir).resolve()
    if not dist_dir.is_dir():
        raise SystemExit(f"Directory not found: {dist_dir}. Run: python scripts/build-agent-dist.py")

    ips = detect_lan_ips()
    handler = make_handler(dist_dir, args.port, args.ingest_port, ips)
    server = http.server.ThreadingHTTPServer((args.bind, args.port), handler)

    print("=" * 64)
    print("  SIME Endpoint Agent Download Server")
    print("=" * 64)
    print(f"  Serving directory : {dist_dir}")
    print("  Open from any LAN device:")
    for ip in ips:
        print(f"    -> http://{ip}:{args.port}/")
    print("  One-line commands:")
    primary = ips[0]
    print(f"    Windows : irm http://{primary}:{args.port}/install.ps1 | iex")
    print(f"    Linux   : curl -fsSL http://{primary}:{args.port}/install.sh | sudo bash")
    print("  Press Ctrl+C to stop.")
    print("=" * 64)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
