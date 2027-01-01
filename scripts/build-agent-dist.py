#!/usr/bin/env python3
"""Build all distributable SIME Endpoint Agent installers into dist/agent/.

Produces:
  - SIME-Agent-Setup.exe     Single-file standalone Windows installer + agent (PyInstaller)
  - sime-agent.pyz           Single-file cross-platform Python zipapp (Python 3.9+, stdlib only)
  - sime-agent-linux.tar.gz  Linux package (sime_agent + install/uninstall scripts)
  - sime-agent-windows.zip   Windows PowerShell installer fallback package
  - sha256.txt               SHA-256 checksums for every built artifact

Run from repo root:
    python scripts/build-agent-dist.py
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
AGENT_DIR = REPO_ROOT / "agent"
OUT_DIR = REPO_ROOT / "dist" / "agent"


def _should_skip(path: Path) -> bool:
    parts = set(path.parts)
    return bool(parts & {"__pycache__", ".pytest_cache"}) or path.suffix in {".pyc", ".pyo"}


def build_zipapp() -> Path:
    """Create a single-file cross-platform zipapp (sime-agent.pyz)."""
    target = OUT_DIR / "sime-agent.pyz"
    with tempfile.TemporaryDirectory(prefix="sime-pyz-") as tmp:
        stage = Path(tmp) / "app"
        stage.mkdir(parents=True)
        shutil.copytree(
            AGENT_DIR / "sime_agent",
            stage / "sime_agent",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )
        shutil.copy2(AGENT_DIR / "sime_agent_app.py", stage / "sime_agent_app.py")
        (stage / "__main__.py").write_text(
            "import sys\nfrom sime_agent_app import main\nraise SystemExit(main())\n",
            encoding="utf-8",
        )
        import zipapp

        zipapp.create_archive(
            stage,
            target=target,
            interpreter="/usr/bin/env python3",
            compressed=True,
        )
    print(f"[OK] zipapp     -> {target} ({target.stat().st_size:,} bytes)")
    return target


def build_linux_tarball() -> Path:
    target = OUT_DIR / "sime-agent-linux.tar.gz"
    with tarfile.open(target, "w:gz") as tar:
        for item in sorted(AGENT_DIR.rglob("*")):
            if _should_skip(item) or not item.is_file():
                continue
            rel = item.relative_to(AGENT_DIR)
            if rel.parts[0] == "tests":
                continue
            tarinfo = tar.gettarinfo(item, arcname=f"sime-agent/{rel.as_posix()}")
            if rel.suffix == ".sh" or rel.name == "sime_agent_app.py":
                tarinfo.mode = 0o755
            else:
                tarinfo.mode = 0o644
            with item.open("rb") as handle:
                tar.addfile(tarinfo, handle)
    print(f"[OK] linux tar  -> {target} ({target.stat().st_size:,} bytes)")
    return target


def build_windows_zip() -> Path:
    target = OUT_DIR / "sime-agent-windows.zip"
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(AGENT_DIR.rglob("*")):
            if _should_skip(item) or not item.is_file():
                continue
            rel = item.relative_to(AGENT_DIR)
            if rel.parts[0] == "tests":
                continue
            zf.write(item, arcname=f"sime-agent/{rel.as_posix()}")
    print(f"[OK] windows zip-> {target} ({target.stat().st_size:,} bytes)")
    return target


def build_windows_exe() -> Path | None:
    if sys.platform != "win32":
        print("[SKIP] Windows .exe build (run on Windows with PyInstaller).")
        return None
    pyinstaller = shutil.which("pyinstaller")
    if not pyinstaller:
        print("[SKIP] PyInstaller not found; install with: pip install pyinstaller")
        return None

    with tempfile.TemporaryDirectory(prefix="sime-pyi-") as tmp:
        work_dir = Path(tmp) / "build"
        spec_dir = Path(tmp) / "spec"
        cmd = [
            pyinstaller,
            "--noconfirm",
            "--clean",
            "--onefile",
            "--console",
            "--name",
            "SIME-Agent-Setup",
            "--paths",
            str(AGENT_DIR),
            "--collect-submodules",
            "sime_agent",
            "--distpath",
            str(OUT_DIR),
            "--workpath",
            str(work_dir),
            "--specpath",
            str(spec_dir),
            str(AGENT_DIR / "sime_agent_app.py"),
        ]
        print("[...] Building SIME-Agent-Setup.exe with PyInstaller...")
        result = subprocess.run(cmd, check=False)
        exe = OUT_DIR / "SIME-Agent-Setup.exe"
        if result.returncode != 0 or not exe.is_file():
            raise SystemExit(f"PyInstaller failed with exit code {result.returncode}")
    print(f"[OK] windows exe-> {exe} ({exe.stat().st_size:,} bytes)")
    return exe


def write_checksums(files: list[Path]) -> Path:
    lines: list[str] = []
    for path in files:
        if not path.is_file():
            continue
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        lines.append(f"{digest.hexdigest()}  {path.name}")
    checksum_file = OUT_DIR / "sha256.txt"
    checksum_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[OK] checksums  -> {checksum_file}")
    return checksum_file


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    built: list[Path] = []
    exe = build_windows_exe()
    if exe:
        built.append(exe)
    built.append(build_zipapp())
    built.append(build_linux_tarball())
    built.append(build_windows_zip())
    write_checksums(built)
    print("\nAll SIME Agent packages ready in:", OUT_DIR)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
