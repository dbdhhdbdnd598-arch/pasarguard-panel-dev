"""The dashboard's brand (its name and logo) is public: the login page shows it before anyone is signed in."""

from pathlib import Path

from fastapi import status

from tests.api import client


def test_brand_defaults_to_the_panel_name():
    response = client.get("/api/brand")

    assert response.status_code == status.HTTP_200_OK, response.text
    assert response.json() == {"name": "PasarGuard", "logo": None}


def test_brand_name_follows_the_environment(monkeypatch):
    monkeypatch.setattr("app.routers.home.dashboard_settings.name", "UDP | NENIX")

    response = client.get("/api/brand")

    assert response.status_code == status.HTTP_200_OK, response.text
    assert response.json()["name"] == "UDP | NENIX"


def test_brand_name_is_trimmed_and_empty_means_default(monkeypatch):
    monkeypatch.setattr("app.routers.home.dashboard_settings.name", "  UDP | NENIX  ")
    assert client.get("/api/brand").json()["name"] == "UDP | NENIX"

    monkeypatch.setattr("app.routers.home.dashboard_settings.name", "   ")
    assert client.get("/api/brand").json()["name"] == "PasarGuard"


def test_brand_logo_is_the_overridden_file_when_one_is_installed(monkeypatch, tmp_path):
    monkeypatch.setattr("dashboard.brand_dir", tmp_path)
    assert client.get("/api/brand").json()["logo"] is None

    (tmp_path / "logo.png").write_bytes(b"png")
    monkeypatch.setattr("app.routers.home.dashboard_settings.name", "PasarGuard")
    assert client.get("/api/brand").json()["logo"] == "/statics/favicon/logo.png"


def _static_app_with_shipped_logo(tmp_path):
    """A dashboard static mount as the panel makes one, over a build dir holding the shipped logo."""
    from fastapi import FastAPI

    from dashboard import DashboardStaticFiles

    statics = tmp_path / "statics"
    (statics / "favicon").mkdir(parents=True)
    (statics / "favicon" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\nshipped")
    (statics / "favicon" / "logo-dark.png").write_bytes(b"\x89PNG\r\n\x1a\nshipped-dark")
    app = FastAPI()
    app.mount("/statics/", DashboardStaticFiles(directory=statics, html=True), name="statics")
    return app


def test_installed_logo_is_served_in_place_of_the_shipped_one(monkeypatch, tmp_path):
    monkeypatch.setattr("dashboard.brand_dir", tmp_path / "brand")
    (tmp_path / "brand").mkdir()
    (tmp_path / "brand" / "logo.png").write_bytes(b"the operator's logo")

    from fastapi.testclient import TestClient

    with TestClient(_static_app_with_shipped_logo(tmp_path)) as c:
        assert c.get("/statics/favicon/logo.png").content == b"the operator's logo"
        # the file the operator did not replace still comes from the image
        assert c.get("/statics/favicon/logo-dark.png").content == b"\x89PNG\r\n\x1a\nshipped-dark"


def test_without_an_installed_logo_everything_comes_from_the_image(monkeypatch, tmp_path):
    monkeypatch.setattr("dashboard.brand_dir", tmp_path / "brand")

    from fastapi.testclient import TestClient

    with TestClient(_static_app_with_shipped_logo(tmp_path)) as c:
        assert c.get("/statics/favicon/logo.png").content == b"\x89PNG\r\n\x1a\nshipped"


def test_brand_dir_is_the_panel_data_directory_by_default():
    import dashboard

    assert dashboard.brand_dir == Path("/var/lib/pasarguard/brand")


def test_an_installed_logo_is_not_cached_so_replacing_the_file_shows_at_once(monkeypatch, tmp_path):
    # A cached brand logo is the one the operator just replaced, for an hour.
    monkeypatch.setattr("dashboard.brand_dir", tmp_path / "brand")
    (tmp_path / "brand").mkdir()
    (tmp_path / "brand" / "logo.png").write_bytes(b"the operator's logo")

    from fastapi.testclient import TestClient

    with TestClient(_static_app_with_shipped_logo(tmp_path)) as c:
        response = c.get("/statics/favicon/logo.png")

    assert "no-cache" in response.headers["cache-control"]
    assert "3600" not in response.headers["cache-control"]


def test_the_shipped_logo_keeps_its_hour_of_cache(monkeypatch, tmp_path):
    monkeypatch.setattr("dashboard.brand_dir", tmp_path / "brand")

    from fastapi.testclient import TestClient

    with TestClient(_static_app_with_shipped_logo(tmp_path)) as c:
        response = c.get("/statics/favicon/logo.png")

    assert response.headers["cache-control"] == "public, max-age=3600"


def test_installed_phone_icons_are_served_in_place_of_the_shipped_ones(monkeypatch, tmp_path):
    monkeypatch.setattr("dashboard.brand_dir", tmp_path / "brand")
    (tmp_path / "brand").mkdir()
    (tmp_path / "brand" / "android-chrome-192x192.png").write_bytes(b"the operator's icon")
    (tmp_path / "brand" / "favicon.ico").write_bytes(b"the operator's favicon")

    from fastapi.testclient import TestClient

    with TestClient(_static_app_with_shipped_logo(tmp_path)) as c:
        assert c.get("/statics/favicon/android-chrome-192x192.png").content == b"the operator's icon"
        assert c.get("/statics/favicon/favicon.ico").content == b"the operator's favicon"
        assert c.get("/statics/favicon/android-chrome-192x192.png").headers["cache-control"] == "no-cache"


def test_the_logo_is_replaced_under_the_dashboard_path_too(monkeypatch, tmp_path):
    # The sidebar builds its URL from window.location.pathname, so it asks for the logo under
    # /dashboard/statics/favicon/logo.png; the mount there must serve the brand file as well.
    monkeypatch.setattr("dashboard.brand_dir", tmp_path / "brand")
    (tmp_path / "brand").mkdir()
    (tmp_path / "brand" / "logo.png").write_bytes(b"the operator's logo")

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from dashboard import DashboardStaticFiles

    statics = tmp_path / "statics"
    (statics / "favicon").mkdir(parents=True)
    (statics / "favicon" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\nshipped")
    build = tmp_path / "build"
    (build / "statics" / "favicon").mkdir(parents=True)
    (build / "statics" / "favicon" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\nshipped")
    app = FastAPI()
    app.mount("/dashboard/", DashboardStaticFiles(directory=build, html=True), name="dashboard")
    app.mount("/statics/", DashboardStaticFiles(directory=statics, html=True), name="statics")

    with TestClient(app) as c:
        assert c.get("/dashboard/statics/favicon/logo.png").content == b"the operator's logo"
        assert c.get("/statics/favicon/logo.png").content == b"the operator's logo"


def test_the_shipped_files_keep_their_cache_and_only_the_installed_ones_are_uncached(monkeypatch, tmp_path):
    # An operator who installed nothing must get exactly the caching the dashboard ships with.
    monkeypatch.setattr("dashboard.brand_dir", tmp_path / "brand")
    build = tmp_path / "build"
    (build / "statics" / "favicon").mkdir(parents=True)
    (build / "statics" / "favicon" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\nshipped-logo")
    (build / "statics" / "favicon" / "android-chrome-192x192.png").write_bytes(b"\x89PNG\r\n\x1a\nshipped-icon")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from dashboard import DashboardStaticFiles

    app = FastAPI()
    app.mount("/dashboard/", DashboardStaticFiles(directory=build, html=True), name="dashboard")

    with TestClient(app) as c:
        assert c.get("/dashboard/statics/favicon/logo.png").headers["cache-control"] == "public, max-age=3600"
        # only the logo is installed; the icon still comes from the image with its own cache
        (tmp_path / "brand").mkdir()
        (tmp_path / "brand" / "logo.png").write_bytes(b"the operator's logo")
        assert c.get("/dashboard/statics/favicon/logo.png").headers["cache-control"] == "no-cache"
        assert (
            c.get("/dashboard/statics/favicon/android-chrome-192x192.png").headers["cache-control"]
            == "public, max-age=31536000, immutable"
        )
