"""Launch the bundled dashboard on the Windows user's machine."""

import argparse
import msvcrt
import os
import shutil
import socket
import sys
from pathlib import Path

import uvicorn
from fastapi import Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import RequestResponseEndpoint
from starlette.responses import Response

from src.utils.app_window import open_app_window
from src.utils.tray import WindowsTrayController

HOST = "127.0.0.1"


class DesktopServer(uvicorn.Server):
    def __init__(
        self,
        config: uvicorn.Config,
        url: str,
        open_browser: bool,
        *,
        app_window: bool = True,
        data_dir: Path | None = None,
    ) -> None:
        super().__init__(config)
        self.url = url
        self.open_browser = open_browser
        self.app_window = app_window
        self.data_dir = data_dir

    def open_console(self) -> None:
        """Open the dashboard in a standalone app window or default browser."""
        profile_dir = (self.data_dir / "app-profile") if self.data_dir else None
        open_app_window(self.url, profile_dir=profile_dir, prefer_app_window=self.app_window)

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        await super().startup(sockets=sockets)
        if self.started:
            print(f"NetScope is ready at {self.url}", flush=True)
            print("Keep this window open. Press Ctrl+C or close it to stop NetScope.", flush=True)
            if self.open_browser:
                try:
                    self.open_console()
                except OSError:
                    print("Open the address above in your browser.", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the NetScope Windows application.")
    parser.add_argument("--port", type=int, default=8765, help="Local port (default: 8765)")
    parser.add_argument("--no-browser", action="store_true", help="Print the URL without opening it")
    parser.add_argument(
        "--no-window",
        action="store_true",
        help="Open in a normal browser tab instead of standalone app window mode",
    )
    parser.add_argument("--no-tray", action="store_true", help="Disable the Windows system tray icon")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")

    local_app_data = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    data_dir = local_app_data / "NetScope"
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        with (data_dir / ".desktop.lock").open("a+b") as instance_lock, socket.socket(
            socket.AF_INET, socket.SOCK_STREAM
        ) as listener:
            instance_lock.seek(0)
            try:
                msvcrt.locking(instance_lock.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise OSError("NetScope is already running. Use the open NetScope window.") from exc

            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            listener.bind((HOST, args.port))
            url = f"http://{HOST}:{listener.getsockname()[1]}"

            os.chdir(data_dir)
            # Import after setting the working directory so the dashboard's
            # config, report, and log paths resolve in the user's data folder.
            from src.dashboard.app import app

            if not shutil.which("nmap"):
                app.state.config.use_nmap = False
            app.add_middleware(TrustedHostMiddleware, allowed_hosts=[HOST])

            @app.middleware("http")
            async def check_scan_origin(
                request: Request, call_next: RequestResponseEndpoint
            ) -> Response:
                origin = request.headers.get("origin")
                if request.method == "POST" and origin is not None and origin != url:
                    return JSONResponse({"detail": "Open NetScope from its local address."}, 403)
                return await call_next(request)

            print(f"NetScope data folder: {data_dir}", flush=True)
            config = uvicorn.Config(
                app, host=HOST, port=args.port, ws="none", proxy_headers=False
            )
            server = DesktopServer(
                config,
                url,
                open_browser=not args.no_browser,
                app_window=not args.no_window,
                data_dir=data_dir,
            )
            tray: WindowsTrayController | None = None
            if not args.no_tray and not args.no_browser:
                tray = WindowsTrayController(
                    url,
                    on_open=server.open_console,
                    on_exit=lambda: setattr(server, "should_exit", True),
                )
                tray.start()
            try:
                server.run(sockets=[listener])
            finally:
                if tray is not None:
                    tray.stop()
            return 0 if server.started else 1
    except OSError as exc:
        print(f"NetScope could not start: {exc}", file=sys.stderr, flush=True)
        if getattr(sys, "frozen", False) and not args.no_browser:
            try:
                input("Press Enter to close this window.")
            except EOFError:
                pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
