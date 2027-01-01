#!/usr/bin/env python3
"""SIME endpoint agent as one executable: installer and runtime.

The same file is the deployment app that IT runs and the background agent that
runs after installation:

* ``SIME-Agent-Setup.exe``            install (Windows, self-elevates)
* ``sime-agent-installer``            install (Linux, run with sudo/pkexec)
* ``... --uninstall``                  stop and remove the agent
* ``... --agent run --config FILE``     internal: the service/task entry point

Installation is native (no PowerShell/Bash helper files are shipped): the app
copies itself to the program directory, writes the agent config, and registers
a boot-time autostart that runs the same executable hidden in the background.
There is no local status UI, so nothing on the endpoint can stop the agent
except uninstalling it.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

APP_TITLE = "SIME Agent"
APP_VERSION = "1.1.0"
TASK_NAME = "SIME Agent"
UI_TASK_NAME = "SIME Agent UI"
SERVICE_NAME = "sime-agent"
IS_WINDOWS = os.name == "nt"
CREATE_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0


def paths() -> dict[str, Path]:
    if IS_WINDOWS:
        base = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SIME"
        return {
            "base": base,
            "agent_dir": base / "Agent",
            "exe": base / "Agent" / "SIME-Agent.exe",
            "config": base / "agent.json",
            "state": base / "state",
        }
    return {
        "base": Path("/etc/sime-agent"),
        "agent_dir": Path("/opt/sime-agent"),
        "exe": Path("/opt/sime-agent/sime-agent"),
        "config": Path("/etc/sime-agent/agent.json"),
        "state": Path("/var/lib/sime-agent"),
    }


def is_admin() -> bool:
    if IS_WINDOWS:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def elevate() -> bool:
    """Re-launch this executable elevated. Returns True when a child started."""
    if IS_WINDOWS:
        params = subprocess.list2cmdline(sys.argv[1:])
        result = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, params or None, None, 1
        )
        if result > 32:
            return True
        if result == 5:
            print("Administrator approval was declined.", file=sys.stderr)
        else:
            print(f"Could not start the elevated installer (code {result}).", file=sys.stderr)
        return False
    pkexec = shutil.which("pkexec")
    if pkexec and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        os.execv(pkexec, [pkexec, sys.executable, *sys.argv[1:]])
    print("Run this installer with sudo.", file=sys.stderr)
    return False


def default_agent_id() -> str:
    host = socket.gethostname().lower()
    ident = re.sub(r"[^A-Za-z0-9_.-]+", "-", host).strip("-._")[:64]
    return "sime-" + (ident or "agent")


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def is_zipapp() -> bool:
    argv0 = Path(sys.argv[0]) if sys.argv and sys.argv[0] else None
    return bool(argv0 and argv0.suffix.lower() == ".pyz" and argv0.is_file())


def runtime_source_file() -> Path:
    if is_frozen():
        return Path(sys.executable)
    if is_zipapp():
        return Path(sys.argv[0]).resolve()
    raise SystemExit(
        "This installer must be run as a packaged executable (SIME-Agent-Setup.exe) "
        "or zipapp (sime-agent.pyz). Use scripts/build-agent-dist.py to build it."
    )


def linux_exec_start(target: dict[str, Path]) -> str:
    if is_zipapp():
        return f'{sys.executable} {target["exe"]} --agent run --config {target["config"]}'
    return f'{target["exe"]} --agent run --config {target["config"]}'


def write_config(
    destination: Path, state_dir: Path, server: str, token: str, agent_id: str
) -> str:
    server = (server or "auto").strip().rstrip("/")
    auto = server.lower() == "auto"
    if not auto and not server.lower().startswith(("http://", "https://")):
        raise SystemExit("--server must start with http:// or https://, or be 'auto'")
    config = {
        "server_url": "auto" if auto else server,
        "token": token or "",
        "agent_id": agent_id or default_agent_id(),
        "hostname": socket.gethostname(),
        "state_dir": str(state_dir),
        "poll_interval_seconds": 5,
        "batch_size": 200,
        "heartbeat_interval_seconds": 60,
        "request_timeout_seconds": 90,
        "verify_tls": False if auto else server.lower().startswith("https://"),
        "log_level": "INFO",
        "collect_all_sources": True,
        "windows": {
            "enabled": IS_WINDOWS,
            "initial_lookback_hours": 24,
        },
        "journald": {
            "enabled": not IS_WINDOWS,
            "units": [],
            "initial_lookback_minutes": 60,
            "decode": True,
        },
        "fim": {
            "enabled": True,
            "interval_seconds": 300,
        },
    }
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return config["server_url"]


def copy_self(target: Path) -> None:
    source = runtime_source_file()
    try:
        if source.resolve() == target.resolve():
            return
    except OSError:
        pass
    target.parent.mkdir(parents=True, exist_ok=True)
    staging = target.with_name(target.name + ".new")
    shutil.copy2(source, staging)
    os.chmod(staging, 0o755)
    for attempt in range(20):
        try:
            os.replace(staging, target)
            return
        except PermissionError:
            if attempt == 19:
                raise
            time.sleep(0.5)


def remove_tree(target: Path) -> None:
    if not target.exists():
        return
    for attempt in range(20):
        try:
            shutil.rmtree(target)
            return
        except (PermissionError, OSError):
            if attempt == 19:
                raise
            time.sleep(0.5)


def ps_quote(value: object) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def run_powershell(script: str) -> subprocess.CompletedProcess[str]:
    handle, name = tempfile.mkstemp(prefix="sime-agent-", suffix=".ps1")
    os.close(handle)
    path = Path(name)
    try:
        path.write_text(script, encoding="utf-8-sig")
        return subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(path),
            ],
            capture_output=True,
            text=True,
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
    finally:
        try:
            path.unlink()
        except OSError:
            pass


def stop_windows_task() -> None:
    subprocess.run(
        ["schtasks.exe", "/End", "/TN", TASK_NAME],
        capture_output=True,
        creationflags=CREATE_NO_WINDOW,
        check=False,
    )
    time.sleep(1)


def register_windows_task(target: dict[str, Path]) -> None:
    argument = f'--agent run --config "{target["config"]}"'
    shortcut_dirs = [
        Path(os.environ.get("ProgramData", r"C:\ProgramData"))
        / "Microsoft"
        / "Windows"
        / "Start Menu"
        / "Programs",
        Path(os.environ.get("PUBLIC", r"C:\Users\Public")) / "Desktop",
    ]
    shortcut_names = ["SIME Agent Status.url", "SIME Agent Status.lnk"]
    removals = [str(folder / name) for folder in shortcut_dirs for name in shortcut_names]
    script = f"""
$ErrorActionPreference = 'Stop'
$action = New-ScheduledTaskAction -Execute {ps_quote(target["exe"])} `
    -Argument {ps_quote(argument)} -WorkingDirectory {ps_quote(target["agent_dir"])}
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName {ps_quote(TASK_NAME)} -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings `
    -Description 'SIME endpoint agent: ships endpoint logs to the SOC platform.' -Force | Out-Null
if (Get-ScheduledTask -TaskName {ps_quote(UI_TASK_NAME)} -ErrorAction SilentlyContinue) {{
    Stop-ScheduledTask -TaskName {ps_quote(UI_TASK_NAME)} -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName {ps_quote(UI_TASK_NAME)} -Confirm:$false
}}
foreach ($path in @({", ".join(ps_quote(item) for item in removals)})) {{
    if (Test-Path -LiteralPath $path) {{ Remove-Item -LiteralPath $path -Force }}
}}
Start-ScheduledTask -TaskName {ps_quote(TASK_NAME)}
"""
    result = run_powershell(script)
    if result.returncode != 0:
        print(result.stdout.strip(), file=sys.stderr)
        print(result.stderr.strip(), file=sys.stderr)
        raise SystemExit("Failed to register the SIME Agent startup task.")


def remove_windows_registration() -> None:
    script = f"""
$ErrorActionPreference = 'SilentlyContinue'
if (Get-ScheduledTask -TaskName {ps_quote(TASK_NAME)} -ErrorAction SilentlyContinue) {{
    Stop-ScheduledTask -TaskName {ps_quote(TASK_NAME)} -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName {ps_quote(TASK_NAME)} -Confirm:$false
}}
if (Get-ScheduledTask -TaskName {ps_quote(UI_TASK_NAME)} -ErrorAction SilentlyContinue) {{
    Stop-ScheduledTask -TaskName {ps_quote(UI_TASK_NAME)} -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName {ps_quote(UI_TASK_NAME)} -Confirm:$false
}}
"""
    run_powershell(script)


def secure_windows_paths(target: dict[str, Path]) -> None:
    icacls = shutil.which("icacls.exe") or "icacls.exe"
    subprocess.run(
        [
            icacls,
            str(target["config"]),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(R)",
            "*S-1-5-32-544:(R)",
        ],
        capture_output=True,
        creationflags=CREATE_NO_WINDOW,
        check=False,
    )
    subprocess.run(
        [
            icacls,
            str(target["state"]),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ],
        capture_output=True,
        creationflags=CREATE_NO_WINDOW,
        check=False,
    )


LINUX_UNIT = """[Unit]
Description=SIME Endpoint Agent (SOC log shipper)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory={agent_dir}
ExecStart={exec_start}
Restart=always
RestartSec=5
User=root
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths={state}

[Install]
WantedBy=multi-user.target
"""


def run_systemctl(*args: str) -> int:
    return subprocess.run(
        ["systemctl", *args], capture_output=True, text=True, check=False
    ).returncode


def install_windows(target: dict[str, Path], server: str, token: str, agent_id: str) -> int:
    stop_windows_task()
    target["agent_dir"].mkdir(parents=True, exist_ok=True)
    copy_self(target["exe"])
    target["state"].mkdir(parents=True, exist_ok=True)
    configured = write_config(target["config"], target["state"], server, token, agent_id)
    secure_windows_paths(target)
    register_windows_task(target)
    print(f"SIME agent v{APP_VERSION} installed and started.")
    print(f"  Program  : {target['exe']}")
    print(f"  Config   : {target['config']}")
    print(f"  State    : {target['state']}")
    print(f"  Logs     : {target['state'] / 'agent.log'}")
    print(f"  Server   : {configured}")
    print(f"  Agent ID : {agent_id or default_agent_id()}")
    print("  Sources  : ALL (Windows Event Log, Firewall, DNS, DHCP, VPN, IIS, Sysmon, PowerShell, Defender, FIM)")
    print("  Autostart: scheduled task 'SIME Agent' (SYSTEM, at boot, restart on failure)")
    print()
    print(f"  Status   : \"{target['exe']}\" --status")
    print(f"  Test     : \"{target['exe']}\" --test")
    print(f"  Doctor   : \"{target['exe']}\" --doctor")
    print(f"  Uninstall: \"{target['exe']}\" --uninstall")
    return 0


def install_linux(target: dict[str, Path], server: str, token: str, agent_id: str) -> int:
    run_systemctl("stop", SERVICE_NAME)
    copy_self(target["exe"])
    target["state"].mkdir(mode=0o750, parents=True, exist_ok=True)
    configured = write_config(target["config"], target["state"], server, token, agent_id)
    os.chmod(target["config"], 0o600)
    unit = Path("/etc/systemd/system") / f"{SERVICE_NAME}.service"
    unit.write_text(
        LINUX_UNIT.format(
            agent_dir=target["agent_dir"],
            exec_start=linux_exec_start(target),
            state=target["state"],
        ),
        encoding="utf-8",
    )
    os.chmod(unit, 0o644)
    run_systemctl("daemon-reload")
    if run_systemctl("enable", SERVICE_NAME) != 0:
        print("systemctl enable failed; the service will not start at boot.", file=sys.stderr)
    run_systemctl("restart", SERVICE_NAME)
    time.sleep(2)
    active = run_systemctl("is-active", "--quiet", SERVICE_NAME) == 0
    if active:
        print(f"SIME agent v{APP_VERSION} installed and running.")
    else:
        print(
            "SIME agent installed, but the service is not active yet.\n"
            f"Check: journalctl -u {SERVICE_NAME} -n 100 --no-pager",
            file=sys.stderr,
        )
    print(f"  Program  : {target['exe']}")
    print(f"  Config   : {target['config']}")
    print(f"  State    : {target['state']}")
    print(f"  Logs     : {target['state'] / 'agent.log'}")
    print(f"  Server   : {configured}")
    print(f"  Agent ID : {agent_id or default_agent_id()}")
    print("  Sources  : ALL (auth/syslog/journald/auditd, Firewall, Web, DNS, DHCP, VPN, DB/App, FIM)")
    print(f"  Service  : {SERVICE_NAME} (enabled at boot, Restart=always)")
    print()
    print(f"  Status   : sudo {target['exe']} --status")
    print(f"  Uninstall: sudo {target['exe']} --uninstall")
    return 0 if active else 1


def _pid_alive(pid: int) -> bool:
    if IS_WINDOWS:
        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            ok = ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
            return bool(ok) and code.value == 259
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def wait_for_pid(pid: int, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return
        time.sleep(0.5)


def relaunch_uninstall_from_temp(target: dict[str, Path], extra: list[str]) -> bool:
    """Windows cannot delete a running executable; finish the job from %TEMP%."""
    if not IS_WINDOWS:
        return False
    try:
        current = Path(sys.executable).resolve()
        current.relative_to(target["agent_dir"].resolve())
    except (OSError, ValueError):
        return False
    temp_exe = Path(tempfile.gettempdir()) / "SIME-Agent-Uninstall.exe"
    shutil.copy2(sys.executable, temp_exe)
    subprocess.Popen(
        [str(temp_exe), "--uninstall", *extra, "--wait-pid", str(os.getpid())],
        close_fds=True,
        creationflags=CREATE_NO_WINDOW,
    )
    return True


def uninstall(target: dict[str, Path], keep_data: bool) -> int:
    if IS_WINDOWS:
        remove_windows_registration()
        stop_windows_task()
        if target["agent_dir"].exists():
            remove_tree(target["agent_dir"])
        if not keep_data:
            for item in (target["config"], target["state"]):
                if item.is_dir():
                    remove_tree(item)
                elif item.exists():
                    item.unlink()
        print("SIME agent stopped and removed.")
        if keep_data:
            print(f"  Kept config and state: {target['base']}")
        return 0

    run_systemctl("disable", "--now", SERVICE_NAME)
    unit = Path("/etc/systemd/system") / f"{SERVICE_NAME}.service"
    if unit.exists():
        unit.unlink()
    run_systemctl("daemon-reload")
    remove_tree(target["agent_dir"])
    if not keep_data:
        remove_tree(target["base"])
        remove_tree(target["state"])
    print("SIME agent stopped and removed.")
    if keep_data:
        print(f"  Kept config and state: {target['base']}, {target['state']}")
    return 0


def run_agent(arguments: list[str]) -> int:
    from sime_agent.cli import main as agent_main

    return agent_main(arguments)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="SIME-Agent",
        description=(
            "Install the SIME endpoint agent. With no options it installs and "
            "starts the agent in the background, at boot, with no local UI."
        ),
    )
    parser.add_argument("--server", default="", help="Platform URL, or 'auto' (default).")
    parser.add_argument("--token", default="", help="Legacy shared token (optional).")
    parser.add_argument("--id", dest="agent_id", default="", help="Stable agent id.")
    parser.add_argument("--uninstall", action="store_true", help="Stop and remove the agent.")
    parser.add_argument("--status", action="store_true", help="Show installed agent status.")
    parser.add_argument("--test", action="store_true", help="Test connectivity and send one test event.")
    parser.add_argument("--doctor", action="store_true", help="Run full diagnostics on config and sources.")
    parser.add_argument("--discover", action="store_true", help="Discover the SIME server on the LAN.")
    parser.add_argument("--keep-data", action="store_true", help="Keep config/state on uninstall.")
    parser.add_argument("--yes", action="store_true", help="Do not ask for confirmation.")
    parser.add_argument("--no-pause", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--wait-pid", type=int, default=0, help=argparse.SUPPRESS)
    parser.add_argument("--version", action="version", version=f"{APP_TITLE} {APP_VERSION}")
    return parser


def pause_if_interactive(enabled: bool) -> None:
    if not enabled:
        return
    try:
        if sys.stdin and sys.stdin.isatty():
            input("\nPress Enter to close...")
    except (EOFError, OSError):
        pass


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--agent":
        return run_agent(sys.argv[2:])

    args = build_parser().parse_args()
    target = paths()

    # Read-only / diagnostic commands do not require reinstalling.
    if args.discover:
        return run_agent(["discover"])
    if args.status:
        cmd = ["status"]
        if target["config"].is_file():
            cmd += ["--config", str(target["config"])]
        return run_agent(cmd)
    if args.doctor:
        cmd = ["doctor"]
        if target["config"].is_file():
            cmd += ["--config", str(target["config"])]
        return run_agent(cmd)
    if args.test:
        cmd = ["test", "--send-test-event"]
        if target["config"].is_file():
            cmd += ["--config", str(target["config"])]
        return run_agent(cmd)

    interactive = len(sys.argv) == 1 and not args.no_pause

    if not is_admin():
        if not elevate():
            return 1
        return 0

    if args.wait_pid:
        wait_for_pid(args.wait_pid)

    if args.uninstall:
        if not args.yes and sys.stdin and sys.stdin.isatty():
            answer = input("Stop and remove the SIME agent from this machine? [y/N] ")
            if not re.match(r"(?i)^y", answer.strip()):
                print("Cancelled. The agent is still running.")
                return 0
        if relaunch_uninstall_from_temp(target, ["--yes"]):
            return 0
        code = uninstall(target, keep_data=args.keep_data)
        pause_if_interactive(not args.yes and not args.no_pause)
        return code

    if IS_WINDOWS:
        code = install_windows(target, args.server, args.token, args.agent_id)
    else:
        code = install_linux(target, args.server, args.token, args.agent_id)
    pause_if_interactive(interactive)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
