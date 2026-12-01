"""Create Windows Desktop and Start Menu shortcuts for NetScope."""

from __future__ import annotations

import argparse
import os
import subprocess  # nosec B404
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def default_target() -> Path:
    """Resolve the default NetScope.exe path (next to script or in dist/build)."""
    candidates = [
        ROOT / "NetScope.exe",
        ROOT / "build" / "windows" / "bundle" / "NetScope" / "NetScope.exe",
        Path(sys.executable),
    ]
    for candidate in candidates:
        if candidate.is_file() and candidate.name.lower() == "netscope.exe":
            return candidate
    return candidates[1]


def create_windows_shortcut(
    shortcut_path: Path,
    target_path: Path,
    *,
    working_dir: Path | None = None,
    icon_path: Path | None = None,
    description: str = "NetScope Network Vulnerability Scanner",
) -> None:
    """Create a Windows .lnk shortcut using WScript.Shell via PowerShell."""
    shortcut_path.parent.mkdir(parents=True, exist_ok=True)
    ps_escape = lambda value: str(value).replace("'", "''")  # noqa: E731
    lines = [
        "$shell = New-Object -ComObject WScript.Shell",
        f"$shortcut = $shell.CreateShortcut('{ps_escape(shortcut_path)}')",
        f"$shortcut.TargetPath = '{ps_escape(target_path)}'",
        f"$shortcut.WorkingDirectory = '{ps_escape(working_dir or target_path.parent)}'",
        f"$shortcut.Description = '{ps_escape(description)}'",
    ]
    if icon_path is not None and icon_path.is_file():
        lines.append(f"$shortcut.IconLocation = '{ps_escape(icon_path)},0'")
    lines.append("$shortcut.Save()")
    subprocess.run(  # nosec B603 B607
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", "; ".join(lines)],
        check=True,
    )


def main() -> int:
    if sys.platform != "win32":
        raise SystemExit("Shortcuts can only be created on Windows.")

    parser = argparse.ArgumentParser(description="Create Desktop and Start Menu shortcuts for NetScope.")
    parser.add_argument("--target", type=Path, default=default_target(), help="Path to NetScope.exe")
    parser.add_argument("--desktop-only", action="store_true", help="Create only the Desktop shortcut")
    parser.add_argument("--start-menu-only", action="store_true", help="Create only the Start Menu shortcut")
    args = parser.parse_args()

    target = args.target.resolve()
    if not target.is_file():
        raise SystemExit(f"Target executable not found: {target}")

    icon = ROOT / "assets" / "netscope.ico"
    if not icon.is_file():
        icon = target

    created: list[Path] = []
    if not args.start_menu_only:
        desktop = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop" / "NetScope.lnk"
        create_windows_shortcut(desktop, target, icon_path=icon)
        created.append(desktop)
    if not args.desktop_only:
        app_data = Path(os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming")))
        start_menu = app_data / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "NetScope.lnk"
        create_windows_shortcut(start_menu, target, icon_path=icon)
        created.append(start_menu)

    for item in created:
        print(f"Created shortcut: {item}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
