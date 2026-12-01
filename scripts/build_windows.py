"""Build the portable Windows x64 release from a clean Python environment."""

import hashlib
import platform
import shutil
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    if sys.platform != "win32" or platform.machine() != "AMD64" or sys.maxsize <= 2**32:
        raise SystemExit("Build NetScope on Windows with x64 Python.")

    release_name = f"NetScope-{version('netscope-scanner')}-windows-x64"
    work_dir = ROOT / "build" / "windows"
    bundle_dir = work_dir / "bundle"
    release_dir = ROOT / "dist"
    work_dir.mkdir(parents=True, exist_ok=True)
    release_dir.mkdir(exist_ok=True)

    icon_path = ROOT / "assets" / "netscope.ico"
    if not icon_path.is_file():
        subprocess.run([sys.executable, str(ROOT / "scripts/generate_icon.py")], cwd=ROOT, check=True)
    version_file = ROOT / "assets" / "version_info.txt"

    subprocess.run(
        [
            sys.executable, "-m", "PyInstaller",
            "--name", "NetScope", "--onedir", "--noconfirm", "--noupx",
            "--icon", str(icon_path),
            "--version-file", str(version_file),
            "--paths", str(ROOT),
            "--specpath", str(work_dir),
            "--workpath", str(work_dir / "pyinstaller"),
            "--distpath", str(bundle_dir),
            "--add-data", f"{ROOT / 'src/dashboard/static'}:src/dashboard/static",
            "--add-data", f"{ROOT / 'config/cve_db.csv'}:config",
            "--add-data", f"{icon_path}:assets",
            "--recursive-copy-metadata", "fastapi",
            "--recursive-copy-metadata", "uvicorn",
            "--copy-metadata", "PyYAML",
            "--copy-metadata", "python-nmap",
            "--copy-metadata", "PyInstaller",
            str(ROOT / "scripts/windows_launcher.py"),
        ],
        cwd=ROOT,
        check=True,
    )

    app_dir = bundle_dir / "NetScope"
    shutil.copyfile(ROOT / "LICENSE", app_dir / "LICENSE.txt")
    shutil.copyfile(ROOT / "docs/windows-app.md", app_dir / "README-Windows.md")
    shutil.copyfile(ROOT / "config/settings.yaml.example", app_dir / "settings.yaml.example")
    shutil.copyfile(Path(sys.base_prefix) / "LICENSE.txt", app_dir / "Python-LICENSE.txt")

    # python-nmap is distributed under GPLv3. Include the application source
    # and the exact upstream wrapper source in the same download as the binary.
    source_dir = app_dir / "source"
    source_dir.mkdir()
    subprocess.run(
        [sys.executable, "-m", "build", "--sdist", "--outdir", str(source_dir)],
        cwd=ROOT,
        check=True,
    )
    subprocess.run(
        [
            sys.executable, "-m", "pip", "download", "--no-deps", "--no-binary=:all:",
            "--dest", str(source_dir), f"python-nmap=={version('python-nmap')}",
        ],
        check=True,
    )
    with (source_dir / "build-dependencies.txt").open("w", encoding="utf-8") as dependencies:
        subprocess.run(
            [sys.executable, "-m", "pip", "freeze", "--exclude-editable"], stdout=dependencies,
            check=True,
        )

    archive = Path(shutil.make_archive(str(work_dir / release_name), "zip", bundle_dir, "NetScope"))
    with archive.open("rb") as archive_file:
        checksum = hashlib.file_digest(archive_file, "sha256").hexdigest()
    release = archive.replace(release_dir / archive.name)
    release.with_suffix(".zip.sha256").write_text(f"{checksum}  {release.name}\n", encoding="ascii")
    print(f"Built {release}")


if __name__ == "__main__":
    main()
