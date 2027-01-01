import atexit
import os
import re
import subprocess
from pathlib import Path

from fastapi.staticfiles import StaticFiles

from app import on_startup
from config import dashboard_settings, runtime_settings, server_settings

base_dir = Path(__file__).parent
build_dir = base_dir / "build"
statics_dir = build_dir / "statics"
# The logo an operator installs for this panel lives here, in the panel's data directory, so it
# changes without a new image. Same file names as the shipped ones under statics/favicon/.
brand_dir = Path(os.environ.get("DASHBOARD_BRAND_DIR") or "/var/lib/pasarguard/brand")
BRAND_FILES = (
    "logo.png",
    "logo-dark.png",
    "logo-pwa.png",
    "android-chrome-192x192.png",
    "android-chrome-512x512.png",
    "apple-touch-icon.png",
    "mstile-150x150.png",
    "mstile-310x310.png",
    "mstile-70x70.png",
    "favicon.ico",
)
NO_CACHE_FILENAMES = {"index.html", "404.html", "sw.js", "manifest.webmanifest"}
HASHED_ASSET_RE = re.compile(r".+-[A-Za-z0-9_-]{6,}\.[A-Za-z0-9]+$")


def brand_logo_installed() -> bool:
    """Whether the operator installed a logo of their own for the dark theme (the one the sidebar shows)."""
    return (brand_dir / "logo.png").is_file()


class DashboardStaticFiles(StaticFiles):
    def lookup_path(self, path):
        # A brand file replaces the shipped one with the same name under favicon/. The same class
        # serves the build under /dashboard/ (path: statics/favicon/<name>) and the statics
        # directory under /statics/ (path: favicon/<name>), and the sidebar asks for the logo
        # under the former.
        brand_file = next(
            (name for name in BRAND_FILES if path in (f"favicon/{name}", f"statics/favicon/{name}")), None
        )
        if brand_file:
            candidate = brand_dir / brand_file
            if candidate.is_file():
                return str(candidate), candidate.stat()
        return super().lookup_path(path)

    def file_response(self, full_path, stat_result, scope, status_code=200):
        response = super().file_response(full_path, stat_result, scope, status_code)
        file_name = Path(full_path).name

        if Path(full_path).parent == brand_dir and file_name in BRAND_FILES:
            # The operator may replace the file at any time; a cached copy would outlive it.
            response.headers["Cache-Control"] = "no-cache"
        elif file_name in NO_CACHE_FILENAMES:
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"
        elif HASHED_ASSET_RE.match(file_name):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        else:
            response.headers.setdefault("Cache-Control", "public, max-age=3600")

        return response


def build_api_interface():
    subprocess.Popen(
        ["bun", "run", "wait-port-gen-api"],
        env={**os.environ, "UVICORN_PORT": str(server_settings.port)},
        cwd=base_dir,
        stdout=subprocess.DEVNULL,
    )


def build():
    proc = subprocess.Popen(
        ["bun", "run", "build", "--outDir", build_dir, "--assetsDir", "statics"],
        env={**os.environ, "VITE_BASE_API": dashboard_settings.vite_base_api},
        cwd=base_dir,
    )
    proc.wait()
    with open(build_dir / "index.html", "r") as file:
        html = file.read()
    with open(build_dir / "404.html", "w") as file:
        file.write(html)
    assert_logos_not_precached(build_dir)


# The service worker precaches what its globPatterns match and never asks the server for those
# files again. The brand files are the operator's to replace outside the image, so a precached copy
# would outlive every replacement: the build refuses to ship one.
PRECACHED_BRAND_RE = re.compile(
    r"statics/favicon/(?:logo(?:-dark|-pwa)?\.png|android-chrome-\d+x\d+\.png|apple-touch-icon\.png|mstile-\d+x\d+\.png|favicon\.ico)"
)


def assert_logos_not_precached(directory: Path) -> None:
    sw = directory / "sw.js"
    if not sw.is_file():
        return
    precached = PRECACHED_BRAND_RE.findall(sw.read_text())
    if precached:
        raise RuntimeError(f"the service worker precaches brand files: {', '.join(precached)}")


def run_dev():
    build_api_interface()
    proc = subprocess.Popen(
        ["bun", "run", "dev", "--base", os.path.join(dashboard_settings.path, "")],
        env={**os.environ, "VITE_BASE_API": dashboard_settings.vite_base_api, "DEBUG": "false"},
        cwd=base_dir,
    )

    atexit.register(proc.terminate)


def run_build(app):
    if runtime_settings.role.runs_panel and not build_dir.is_dir():
        build()

    app.mount(dashboard_settings.path, DashboardStaticFiles(directory=build_dir, html=True), name="dashboard")
    app.mount("/statics/", DashboardStaticFiles(directory=statics_dir, html=True), name="statics")


def setup_dashboard(app):
    @on_startup
    def run_dashboard():
        if runtime_settings.debug:
            run_dev()
        else:
            run_build(app)
