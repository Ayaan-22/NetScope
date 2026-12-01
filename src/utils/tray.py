"""Native Win32 system tray controller for NetScope (zero external dependencies)."""

from __future__ import annotations

import ctypes
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

ID_OPEN = 1001
ID_COPY_URL = 1002
ID_EXIT = 1003

WM_DESTROY = 0x0002
WM_COMMAND = 0x0111
WM_USER = 0x0400
WM_TRAYICON = WM_USER + 20
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205

NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002
NIF_MESSAGE = 0x00000001
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004

IMAGE_ICON = 1
LR_LOADFROMFILE = 0x0010
LR_DEFAULTSIZE = 0x0040
IDI_APPLICATION = 32512

MF_STRING = 0x00000000
MF_SEPARATOR = 0x00000800
TPM_RIGHTALIGN = 0x0008
TPM_BOTTOMALIGN = 0x0020

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002


def resolve_icon_path() -> Path | None:
    """Locate netscope.ico in either a frozen PyInstaller bundle or source tree."""
    candidates: list[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(Path(meipass) / "assets" / "netscope.ico")
    candidates.append(Path(__file__).resolve().parents[2] / "assets" / "netscope.ico")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def copy_text_to_clipboard(text: str) -> bool:
    """Copy *text* to the Windows clipboard using Win32 APIs."""
    if sys.platform != "win32":
        return False
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    encoded = (text + "\0").encode("utf-16-le")

    if not user32.OpenClipboard(None):
        return False
    try:
        user32.EmptyClipboard()
        handle = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(encoded))
        if not handle:
            return False
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            kernel32.GlobalFree(handle)
            return False
        try:
            ctypes.memmove(ptr, encoded, len(encoded))
        finally:
            kernel32.GlobalUnlock(handle)
        if not user32.SetClipboardData(CF_UNICODETEXT, handle):
            kernel32.GlobalFree(handle)
            return False
        return True
    finally:
        user32.CloseClipboard()


class WindowsTrayController:
    """Runs a lightweight Win32 system tray icon on a background daemon thread."""

    def __init__(
        self,
        url: str,
        *,
        on_open: Callable[[], None],
        on_exit: Callable[[], None],
        icon_path: Path | None = None,
    ) -> None:
        self.url = url
        self.on_open = on_open
        self.on_exit = on_exit
        self.icon_path = icon_path if icon_path is not None else resolve_icon_path()
        self._hwnd: int | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._stop_requested = threading.Event()

    def start(self) -> bool:
        """Start the tray icon thread on Windows. Returns False on other platforms."""
        if sys.platform != "win32" or self._thread is not None:
            return False
        self._thread = threading.Thread(target=self._run_loop, name="netscope-tray", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=3.0)
        return self._hwnd is not None

    def stop(self) -> None:
        """Signal the tray message loop to remove its icon and exit."""
        self._stop_requested.set()
        hwnd = self._hwnd
        if sys.platform == "win32" and hwnd:
            ctypes.windll.user32.PostMessageW(hwnd, WM_DESTROY, 0, 0)
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def handle_command(self, command_id: int) -> None:
        """Dispatch a tray menu command ID."""
        if command_id == ID_OPEN:
            self.on_open()
        elif command_id == ID_COPY_URL:
            copy_text_to_clipboard(self.url)
        elif command_id == ID_EXIT:
            self.on_exit()
            self._stop_requested.set()
            if sys.platform == "win32" and self._hwnd:
                ctypes.windll.user32.PostMessageW(self._hwnd, WM_DESTROY, 0, 0)

    def _run_loop(self) -> None:  # pragma: no cover - requires live Win32 desktop session
        if sys.platform != "win32":
            self._ready.set()
            return

        from ctypes import wintypes

        user32 = ctypes.windll.user32
        shell32 = ctypes.windll.shell32
        kernel32 = ctypes.windll.kernel32

        wndproc_type = ctypes.WINFUNCTYPE(
            ctypes.c_ssize_t,
            wintypes.HWND,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPARAM,
        )

        class WNDCLASSW(ctypes.Structure):
            _fields_ = [
                ("style", wintypes.UINT),
                ("lpfnWndProc", wndproc_type),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE),
                ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HANDLE),
                ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR),
            ]

        class NOTIFYICONDATAW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("hWnd", wintypes.HWND),
                ("uID", wintypes.UINT),
                ("uFlags", wintypes.UINT),
                ("uCallbackMessage", wintypes.UINT),
                ("hIcon", wintypes.HICON),
                ("szTip", wintypes.WCHAR * 128),
            ]

        def show_menu(hwnd: int) -> None:
            menu = user32.CreatePopupMenu()
            if not menu:
                return
            try:
                user32.AppendMenuW(menu, MF_STRING, ID_OPEN, "Open Dashboard")
                user32.AppendMenuW(menu, MF_STRING, ID_COPY_URL, "Copy Local URL")
                user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
                user32.AppendMenuW(menu, MF_STRING, ID_EXIT, "Exit NetScope")
                user32.SetMenuDefaultItem(menu, ID_OPEN, False)
                point = wintypes.POINT()
                user32.GetCursorPos(ctypes.byref(point))
                user32.SetForegroundWindow(hwnd)
                user32.TrackPopupMenu(
                    menu, TPM_RIGHTALIGN | TPM_BOTTOMALIGN, point.x, point.y, 0, hwnd, None
                )
            finally:
                user32.DestroyMenu(menu)

        def wnd_proc(hwnd: int, msg: int, wparam: int, lparam: int) -> Any:
            if msg == WM_TRAYICON:
                if lparam == WM_LBUTTONDBLCLK:
                    self.handle_command(ID_OPEN)
                elif lparam == WM_RBUTTONUP:
                    show_menu(hwnd)
                return 0
            if msg == WM_COMMAND:
                self.handle_command(wparam & 0xFFFF)
                return 0
            if msg == WM_DESTROY:
                user32.PostQuitMessage(0)
                return 0
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        hinstance = kernel32.GetModuleHandleW(None)
        class_name = f"NetScopeTray_{id(self)}"
        wnd_proc_ref = wndproc_type(wnd_proc)
        wc = WNDCLASSW(
            style=0,
            lpfnWndProc=wnd_proc_ref,
            cbClsExtra=0,
            cbWndExtra=0,
            hInstance=hinstance,
            hIcon=None,
            hCursor=None,
            hbrBackground=None,
            lpszMenuName=None,
            lpszClassName=class_name,
        )
        atom = user32.RegisterClassW(ctypes.byref(wc))
        if not atom:
            self._ready.set()
            return

        hwnd = user32.CreateWindowExW(
            0, class_name, "NetScope", 0, 0, 0, 0, 0, None, None, hinstance, None
        )
        if not hwnd:
            user32.UnregisterClassW(class_name, hinstance)
            self._ready.set()
            return

        hicon = None
        if self.icon_path is not None:
            hicon = user32.LoadImageW(
                None, str(self.icon_path), IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE
            )
        if not hicon:
            hicon = user32.LoadIconW(None, IDI_APPLICATION)

        nid = NOTIFYICONDATAW(
            cbSize=ctypes.sizeof(NOTIFYICONDATAW),
            hWnd=hwnd,
            uID=1,
            uFlags=NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage=WM_TRAYICON,
            hIcon=hicon,
            szTip=f"NetScope — Running ({self.url.removeprefix('http://')})"[:127],
        )
        shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))
        self._hwnd = hwnd
        self._ready.set()

        msg = wintypes.MSG()
        try:
            while not self._stop_requested.is_set() and user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
            user32.DestroyWindow(hwnd)
            user32.UnregisterClassW(class_name, hinstance)
            self._hwnd = None
