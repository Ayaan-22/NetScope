"""Launch the NetScope dashboard in a standalone desktop app window."""

from __future__ import annotations

import os
import shutil
import subprocess  # nosec B404
import sys
import webbrowser
from pathlib import Path

_EDGE_CANDIDATES = (
    Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
    / "Microsoft"
    / "Edge"
    / "Application"
    / "msedge.exe",
    Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    / "Microsoft"
    / "Edge"
    / "Application"
    / "msedge.exe",
    Path(os.environ.get("LOCALAPPDATA", ""))
    / "Microsoft"
    / "Edge"
    / "Application"
    / "msedge.exe",
)

_CHROME_CANDIDATES = (
    Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    / "Google"
    / "Chrome"
    / "Application"
    / "chrome.exe",
    Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
    / "Google"
    / "Chrome"
    / "Application"
    / "chrome.exe",
    Path(os.environ.get("LOCALAPPDATA", ""))
    / "Google"
    / "Chrome"
    / "Application"
    / "chrome.exe",
)


def find_app_browser() -> Path | None:
    """Return the path to a Chromium-based browser that supports --app mode."""
    if sys.platform == "win32":
        for candidate in (*_EDGE_CANDIDATES, *_CHROME_CANDIDATES):
            if candidate.is_file():
                return candidate
    for command in ("msedge", "microsoft-edge", "google-chrome", "chromium"):
        resolved = shutil.which(command)
        if resolved:
            return Path(resolved)
    return None


def open_app_window(
    url: str,
    *,
    profile_dir: Path | None = None,
    prefer_app_window: bool = True,
) -> subprocess.Popen[bytes] | None:
    """Open *url* in a standalone browser app window, falling back to webbrowser.open.

    Honors an explicit ``BROWSER`` environment variable first so automated
    tests and custom user launchers continue to work.
    """
    if os.environ.get("BROWSER") or not prefer_app_window:
        webbrowser.open(url, new=2)
        return None

    browser = find_app_browser()
    if browser is None:
        webbrowser.open(url, new=2)
        return None

    args = [
        str(browser),
        f"--app={url}",
        "--new-window",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    if profile_dir is not None:
        profile_dir.mkdir(parents=True, exist_ok=True)
        args.append(f"--user-data-dir={profile_dir}")

    creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) if sys.platform == "win32" else 0
    try:
        return subprocess.Popen(  # nosec B603
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
    except OSError:
        webbrowser.open(url, new=2)
        return None
