# NetScope for Windows

1. Extract the entire ZIP to a folder.
2. Open `NetScope.exe`. The dashboard opens at `http://127.0.0.1:8765` in your default browser.
3. Keep the NetScope console window open while using the dashboard. Press Ctrl+C in that window to stop the application.

The release includes its Python runtime. The dashboard listens on this computer only. Scan systems you own or have permission to assess.

## Reports, logs, and settings

NetScope writes reports and logs to `%LOCALAPPDATA%\NetScope\reports` and `%LOCALAPPDATA%\NetScope\logs` by default. This data stays in place when you replace the extracted application folder. For a custom configuration, copy the included `settings.yaml.example` to `%LOCALAPPDATA%\NetScope\config\settings.yaml` and edit it.

Basic scanning works with the bundled runtime. Install [Nmap for Windows](https://nmap.org/download.html#windows) separately and make it available on your PATH to use optional service and version enrichment.

If port 8765 is in use, open PowerShell in the extracted NetScope folder and run `.\NetScope.exe --port 8766`.

## Build from source

Run these commands from the repository root with 64-bit Python 3.11 on Windows.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[windows-build]"
.\.venv\Scripts\python.exe scripts\build_windows.py
```

The build writes the release ZIP and its SHA-256 checksum to `dist\`. The ZIP
includes the NetScope source and the matching upstream Python Nmap wrapper
source in `source\`.
