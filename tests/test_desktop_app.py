"""Tests for desktop app window launching, icon generation, tray, and shortcuts."""

from __future__ import annotations

import struct
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from scripts import create_shortcut, generate_icon
from src.utils import app_window, tray


def test_open_app_window_respects_browser_env(monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[tuple[str, int]] = []
    monkeypatch.setenv("BROWSER", "custom-browser")
    monkeypatch.setattr(app_window.webbrowser, "open", lambda url, new=0: opened.append((url, new)))

    proc = app_window.open_app_window("http://127.0.0.1:8765")

    assert proc is None
    assert opened == [("http://127.0.0.1:8765", 2)]


def test_open_app_window_launches_chromium_app_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("BROWSER", raising=False)
    fake_browser = tmp_path / "msedge.exe"
    fake_browser.write_bytes(b"")
    monkeypatch.setattr(app_window, "find_app_browser", lambda: fake_browser)

    launched: list[list[str]] = []
    fake_proc = MagicMock()

    def fake_popen(args: list[str], **kwargs: object) -> MagicMock:
        launched.append(args)
        return fake_proc

    monkeypatch.setattr(app_window.subprocess, "Popen", fake_popen)

    profile = tmp_path / "app-profile"
    proc = app_window.open_app_window("http://127.0.0.1:8765", profile_dir=profile)

    assert proc is fake_proc
    assert profile.is_dir()
    assert launched and launched[0][0] == str(fake_browser)
    assert "--app=http://127.0.0.1:8765" in launched[0]
    assert f"--user-data-dir={profile}" in launched[0]


def test_open_app_window_falls_back_when_no_browser(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BROWSER", raising=False)
    monkeypatch.setattr(app_window, "find_app_browser", lambda: None)
    opened: list[str] = []
    monkeypatch.setattr(app_window.webbrowser, "open", lambda url, new=0: opened.append(url))

    proc = app_window.open_app_window("http://127.0.0.1:8765")

    assert proc is None
    assert opened == ["http://127.0.0.1:8765"]


def test_generate_icon_creates_valid_multi_size_ico(tmp_path: Path) -> None:
    out = tmp_path / "netscope.ico"
    result = generate_icon.build_ico(out, sizes=(16, 32, 48))

    assert result == out
    data = out.read_bytes()
    reserved, img_type, count = struct.unpack("<HHH", data[:6])
    assert (reserved, img_type, count) == (0, 1, 3)


def test_tray_controller_dispatches_commands(monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[bool] = []
    exited: list[bool] = []
    copied: list[str] = []
    monkeypatch.setattr(tray, "copy_text_to_clipboard", lambda text: copied.append(text) or True)

    controller = tray.WindowsTrayController(
        "http://127.0.0.1:8765",
        on_open=lambda: opened.append(True),
        on_exit=lambda: exited.append(True),
    )
    controller.handle_command(tray.ID_OPEN)
    controller.handle_command(tray.ID_COPY_URL)
    controller.handle_command(tray.ID_EXIT)

    assert opened == [True]
    assert copied == ["http://127.0.0.1:8765"]
    assert exited == [True]


def test_resolve_icon_path_finds_repo_asset() -> None:
    icon = tray.resolve_icon_path()
    assert icon is not None and icon.is_file()


def test_create_windows_shortcut_invokes_powershell(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(
        create_shortcut.subprocess, "run", lambda cmd, check=False: calls.append(cmd)
    )
    target = tmp_path / "NetScope.exe"
    target.write_bytes(b"")
    shortcut = tmp_path / "NetScope.lnk"

    create_shortcut.create_windows_shortcut(shortcut, target)

    assert calls and calls[0][0] == "powershell"
    assert str(shortcut) in calls[0][-1]
    assert str(target) in calls[0][-1]
    if sys.platform == "win32":
        assert "WScript.Shell" in calls[0][-1]
