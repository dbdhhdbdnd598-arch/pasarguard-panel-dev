"""Tests for before_old_image.py: the database a new (OpenVPN) panel leaves behind must boot the previous image.

Each test builds the "upgraded with OpenVPN" state through the app's own API on a throwaway database, runs the
script, then reads the result the way the previous image does: with an enum that has no ``openvpn`` value, and
through alembic.

SQLite always runs. MySQL runs when ROLLBACK_TEST_MYSQL_URL points at a real server the tests may create and drop
databases on (the client's is mysql:lts). Set it up with:

    docker run -d --name mysql -e MYSQL_ROOT_PASSWORD=testroot mysql:lts
    ROLLBACK_TEST_MYSQL_URL="mysql+pymysql://root:testroot@127.0.0.1:3306/" python -m pytest -v
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from sqlalchemy import text

TOOLS = Path(__file__).parent
PROJECT = TOOLS.parent.parent
sys.path.insert(0, str(PROJECT))

OPENVPN_REVISION = "7c1e4a9b3d02"
PREVIOUS_REVISION = "24b15fc6d09a"
MYSQL_ADMIN = os.environ.get("ROLLBACK_TEST_MYSQL_URL", "")
TAG = "ovpn-udp"
XRAY_TAG = "xray-in"
XRAY_CONFIG = {
    "log": {"loglevel": "warning"},
    "inbounds": [
        {
            "tag": XRAY_TAG,
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "vless",
            "settings": {"decryption": "none", "clients": []},
        }
    ],
    "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
}


def _run(url: str, *extra, check=True):
    # The app's URLs name its async drivers; the tool, like rollback_schema.py, is a sync script.
    proc = subprocess.run(
        [sys.executable, str(TOOLS / "before_old_image.py"), "--url", _alembic_url(url), *extra],
        capture_output=True,
        text=True,
        check=False,
    )
    if check:
        assert proc.returncode == 0, f"rc={proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    return proc


def _alembic_url(url: str) -> str:
    return url.replace("sqlite+aiosqlite", "sqlite").replace("mysql+asyncmy", "mysql+pymysql")


def _upgrade_to_head(url: str) -> str:
    """Run alembic the way the new image does at start, and return the revision it lands on."""
    cfg = Config(str(PROJECT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT / "app/db/migrations"))
    cfg.set_main_option("sqlalchemy.url", _alembic_url(url).replace("%", "%%"))
    engine = _engine(url)
    try:
        with engine.connect() as connection:
            cfg.attributes["connection"] = connection
            command.upgrade(cfg, "head")
        return _revision(url)
    finally:
        engine.dispose()


class Panel:
    """A throwaway panel: the real app, started the way the image starts it, on the given database."""

    def __init__(self, url: str, port: int):
        self.url = url
        self.port = port
        self.base = f"http://127.0.0.1:{port}"
        self._proc = None
        self.token = None

    def start(self) -> None:
        import time

        import httpx

        env = {
            **os.environ,
            "SQLALCHEMY_DATABASE_URL": self.url,
            "UVICORN_HOST": "127.0.0.1",
            "UVICORN_PORT": str(self.port),
            "ROLE": "all-in-one",
            "BACKUP_SERVICE_ENABLED": "false",
            "DOCS": "false",
            "WEBHOOK_URL": "",
            " TELEGRAM_BOT_TOKEN": "",
        }
        env.pop("TELEGRAM_BOT_TOKEN", None)
        # start.sh: migrations first, then the app.
        subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=PROJECT,
            env=env,
            check=True,
            capture_output=True,
        )
        self._proc = subprocess.Popen(
            [sys.executable, "main.py"], cwd=PROJECT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            try:
                if httpx.get(f"{self.base}/api/setup/owner", timeout=2).status_code in (200, 404, 405):
                    return
            except httpx.HTTPError:
                pass
            if self._proc.poll() is not None:
                raise RuntimeError("the throwaway panel exited during startup")
            time.sleep(0.5)
        raise RuntimeError("the throwaway panel did not come up")

    def stop(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()

    def request(self, method: str, path: str, *, expect: int | None = 200, **kwargs):
        import httpx

        headers = kwargs.pop("headers", {})
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        response = httpx.request(
            method, f"{self.base}{path}", headers=headers, timeout=30, follow_redirects=True, **kwargs
        )
        if expect is not None:
            assert response.status_code == expect, f"{method} {path} -> {response.status_code}\n{response.text}"
        return response

    def become_owner(self) -> None:
        """Create the owner through the setup endpoint, with a key written straight into the database."""
        import uuid
        from datetime import UTC, datetime, timedelta

        key = str(uuid.uuid4())
        engine = _engine(self.url)
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO temp_keys (`key`, action, expires_at) VALUES (:k, 'pending', :e)"),
                {"k": key, "e": datetime.now(UTC) + timedelta(minutes=5)},
            )
        engine.dispose()
        self.request(
            "POST",
            "/api/setup/owner",
            expect=201,
            json={"username": "owner", "password": "Owner#Password12", "key": key},
        )
        response = self.request(
            "POST",
            "/api/admin/token",
            expect=None,
            data={"username": "owner", "password": "Owner#Password12"},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert response.status_code == 200, response.text
        self.token = response.json()["access_token"]

    def seed(self) -> dict:
        """Everything a rollback has to tell apart: an OpenVPN core with its inbound, host and group, a user who
        only has that group, a user who has it next to an xray group, a Telegram user with a secret, an xray user."""
        core = self.request(
            "POST",
            "/api/core",
            expect=201,
            json={
                "name": "rollback-openvpn",
                "type": "openvpn",
                "exclude_inbound_tags": [],
                "fallbacks_inbound_tags": [],
                "config": {
                    "instances": [{"tag": TAG, "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"}],
                    "pki": "generate",
                },
            },
        ).json()
        host = self.request(
            "POST",
            "/api/host",
            expect=201,
            json={
                "remark": "ovpn-host",
                "address": ["vpn.example.net"],
                "port": 1194,
                "inbound_tag": TAG,
                "priority": 1,
            },
        ).json()
        vpn_group = self.request(
            "POST", "/api/group", expect=201, json={"name": "vpn-only", "inbound_tags": [TAG]}
        ).json()
        self.request(
            "POST",
            "/api/core",
            expect=201,
            json={
                "name": "xray",
                "type": "xray",
                "exclude_inbound_tags": [],
                "fallbacks_inbound_tags": [],
                "config": XRAY_CONFIG,
            },
        )
        xray_group = self.request(
            "POST", "/api/group", expect=201, json={"name": "xray-and-vpn", "inbound_tags": [XRAY_TAG, TAG]}
        ).json()
        xray_only = self.request(
            "POST", "/api/group", expect=201, json={"name": "xray-only", "inbound_tags": [XRAY_TAG]}
        ).json()
        vpn_user = self.request(
            "POST", "/api/user", expect=201, json={"username": "vpn-only-user", "group_ids": [vpn_group["id"]]}
        ).json()
        mixed_user = self.request(
            "POST",
            "/api/user",
            expect=201,
            json={"username": "mixed-user", "group_ids": [xray_group["id"], xray_only["id"]]},
        ).json()
        xray_user = self.request(
            "POST", "/api/user", expect=201, json={"username": "xray-user", "group_ids": [xray_only["id"]]}
        ).json()
        telegram_user = self._seed_telegram_user(xray_only["id"])
        return {
            "core": core,
            "host": host,
            "vpn_group": vpn_group,
            "xray_group": xray_group,
            "xray_only": xray_only,
            "vpn_user": vpn_user,
            "mixed_user": mixed_user,
            "xray_user": xray_user,
            "telegram_user": telegram_user,
        }

    def _seed_telegram_user(self, group_id: int) -> dict:
        """A Telegram user the way the previous panel writes one: an mtproto core, and a secret in its settings.

        The secret is written directly because the mtproto write paths are not this test's subject; what matters
        is that the rollback leaves the stored bytes alone.
        """
        tag = "tg-in"
        self.request(
            "POST",
            "/api/core",
            expect=201,
            json={
                "name": "telegram",
                "type": "mtproto",
                "exclude_inbound_tags": [],
                "fallbacks_inbound_tags": [],
                "config": {
                    "inbound_tag": tag,
                    "general": {"modes": {"classic": False, "secure": False, "tls": True}},
                    "server": {"port": 443},
                    "censorship": {"tls_domain": "www.example.org"},
                },
            },
        )
        group = self.request("POST", "/api/group", expect=201, json={"name": "telegram", "inbound_tags": [tag]}).json()
        user = self.request(
            "POST", "/api/user", expect=201, json={"username": "telegram-user", "group_ids": [group["id"]]}
        ).json()
        secret = "0123456789abcdef0123456789abcdef"
        engine = _engine(self.url)
        with engine.begin() as conn:
            raw = conn.execute(text("SELECT proxy_settings FROM users WHERE id = :id"), {"id": user["id"]}).scalar_one()
            settings = json.loads(raw) if isinstance(raw, (str, bytes)) else dict(raw)
            settings["mtproto"] = {**settings.get("mtproto", {}), "secret": secret}
            conn.execute(
                text("UPDATE users SET proxy_settings = :p WHERE id = :id"),
                {"p": json.dumps(settings), "id": user["id"]},
            )
        engine.dispose()
        user["secret"] = secret
        return user


def _free_port() -> int:
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(params=["sqlite", "mysql"])
def database(request, tmp_path):
    """A throwaway database URL on both engines; MySQL is skipped unless its server is configured."""
    if request.param == "sqlite":
        yield f"sqlite+aiosqlite:///{tmp_path / 'panel.db'}"
        return
    if not MYSQL_ADMIN:
        pytest.skip("set ROLLBACK_TEST_MYSQL_URL to a MySQL server the tests may create databases on")
    name = f"rb_before_{request.node.name.replace('[', '_').replace(']', '')}"[:48]
    admin = sa.create_engine(MYSQL_ADMIN, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f"DROP DATABASE IF EXISTS {name}"))
        conn.execute(text(f"CREATE DATABASE {name} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"))
    admin.dispose()
    yield MYSQL_ADMIN.rsplit("/", 1)[0].replace("mysql+pymysql", "mysql+asyncmy") + f"/{name}"
    admin = sa.create_engine(MYSQL_ADMIN, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f"DROP DATABASE IF EXISTS {name}"))
    admin.dispose()


@pytest.fixture
def upgraded(database):
    """The database after the new panel ran on it: alembic at 7c1e4a9b3d02, with OpenVPN rows the API wrote."""
    panel = Panel(database, _free_port())
    panel.start()
    try:
        panel.become_owner()
        seeded = panel.seed()
    finally:
        panel.stop()
    assert _revision(database) == OPENVPN_REVISION
    return database, seeded


def _engine(url: str):
    # NullPool: a pooled connection that outlives the helper looks like a running panel to the script's liveness check.
    return sa.create_engine(_alembic_url(url), poolclass=sa.NullPool)


def _revision(url: str) -> str:
    engine = _engine(url)
    try:
        with engine.connect() as conn:
            return conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    finally:
        engine.dispose()


def _rows(url: str, sql: str) -> list[tuple]:
    engine = _engine(url)
    try:
        with engine.connect() as conn:
            return [tuple(row) for row in conn.execute(text(sql))]
    finally:
        engine.dispose()


SNAPSHOT_TABLES = ("core_configs", "inbounds", "hosts", "groups", "users")


def _snapshot(url: str) -> dict[str, list[tuple]]:
    """Every row of the tables a rollback can touch. ``groups`` is reserved on MySQL, so it is quoted per engine."""
    engine = _engine(url)
    try:
        with engine.connect() as conn:
            quote = conn.dialect.identifier_preparer.quote
            return {
                table: [tuple(row) for row in conn.execute(text(f"SELECT * FROM {quote(table)} ORDER BY id"))]
                for table in SNAPSHOT_TABLES
            }
    finally:
        engine.dispose()


def _group_id_by_name(url: str, name: str) -> list[tuple]:
    engine = _engine(url)
    try:
        with engine.connect() as conn:
            quoted = conn.dialect.identifier_preparer.quote("groups")
            return [tuple(r) for r in conn.execute(text(f"SELECT id FROM {quoted} WHERE name = :n"), {"n": name})]
    finally:
        engine.dispose()


def _user_bytes(url: str, user_id: int) -> bytes:
    """A user's row as stored, so that a before/after comparison is byte-for-byte."""
    engine = _engine(url)
    try:
        with engine.connect() as conn:
            row = conn.execute(text("SELECT * FROM users WHERE id = :id"), {"id": user_id}).one()
            return json.dumps([str(value) for value in row], ensure_ascii=False).encode()
    finally:
        engine.dispose()


def _old_core_types(url: str) -> list[str]:
    """Load core_configs the way the previous image does: its CoreType enum has no ``openvpn`` member."""
    from sqlalchemy import Enum as SqlEnum

    old_core_type = SqlEnum("xray", "wg", "mtproto", "singbox", name="coretype")
    metadata = sa.MetaData()
    # Define the column explicitly rather than reflecting it: the previous image's ORM has no ``openvpn``.
    table = sa.Table(
        "core_configs",
        metadata,
        sa.Column("id", sa.BigInteger, primary_key=True),
        sa.Column("name", sa.String(256)),
        sa.Column("type", old_core_type),
    )
    engine = _engine(url)
    try:
        with engine.connect() as conn:
            return [row.type for row in conn.execute(sa.select(table))]
    finally:
        engine.dispose()


def test_report_only_lists_the_openvpn_footprint_and_changes_nothing(upgraded):
    url, _ = upgraded
    before = _snapshot(url)

    proc = _run(url)  # no --yes

    assert proc.returncode == 0
    assert "rollback-openvpn" in proc.stdout
    assert TAG in proc.stdout and "ovpn-host" in proc.stdout
    assert "vpn-only-user" in proc.stdout
    assert "24b15fc6d09a" in proc.stdout
    assert _revision(url) == OPENVPN_REVISION
    assert _snapshot(url) == before


def test_after_rollback_the_previous_image_loads_core_configs_and_keeps_other_users(upgraded):
    url, seeded = upgraded
    telegram_before = _user_bytes(url, seeded["telegram_user"]["id"])
    xray_before = _user_bytes(url, seeded["xray_user"]["id"])
    xray_core_before = _rows(url, "SELECT * FROM core_configs WHERE name IN ('xray', 'telegram') ORDER BY id")
    xray_hosts_before = _rows(url, "SELECT * FROM hosts WHERE inbound_tag <> 'ovpn-udp' ORDER BY id")

    proc = _run(url, "--yes")

    assert _revision(url) == PREVIOUS_REVISION
    assert [t for t in _old_core_types(url) if t == "openvpn"] == []  # the previous image's enum loads the table
    assert _old_core_types(url) and all(t in ("xray", "wg", "mtproto", "singbox") for t in _old_core_types(url))
    assert _rows(url, "SELECT tag FROM inbounds WHERE tag = 'ovpn-udp'") == []
    assert _rows(url, "SELECT id FROM hosts WHERE inbound_tag = 'ovpn-udp'") == []
    assert _group_id_by_name(url, "vpn-only") == []
    # A group that mixes an OpenVPN inbound with an xray one keeps its xray inbound and survives.
    mixed_links = _rows(
        url,
        f"SELECT inbound_id FROM inbounds_groups_association WHERE group_id = {seeded['xray_group']['id']}",
    )
    xray_inbound_id = _rows(url, f"SELECT id FROM inbounds WHERE tag = '{XRAY_TAG}'")
    assert mixed_links == xray_inbound_id
    # The Telegram and xray users, cores and hosts are byte-identical.
    assert _user_bytes(url, seeded["telegram_user"]["id"]) == telegram_before
    assert _user_bytes(url, seeded["xray_user"]["id"]) == xray_before
    assert _rows(url, "SELECT * FROM core_configs WHERE name IN ('xray', 'telegram') ORDER BY id") == xray_core_before
    assert _rows(url, "SELECT * FROM hosts WHERE inbound_tag <> 'ovpn-udp' ORDER BY id") == xray_hosts_before
    # The user who only had the OpenVPN group still exists, without the credentials and with its other settings.
    vpn_settings = json.loads(
        _rows(url, f"SELECT proxy_settings FROM users WHERE id = {seeded['vpn_user']['id']}")[0][0]
    )
    assert "openvpn" not in vpn_settings
    assert _rows(url, "SELECT id FROM users WHERE username = 'vpn-only-user'") == [(seeded["vpn_user"]["id"],)]
    assert proc.stdout.count("Start the previous image") == 1


def test_the_new_image_can_run_forward_again_after_the_rollback(upgraded):
    url, _ = upgraded
    _run(url, "--yes")

    assert _upgrade_to_head(url) == OPENVPN_REVISION


def test_refuses_while_another_connection_holds_the_database_open(upgraded):
    """A running panel keeps pooled connections to the database; the script must not write under it.

    Only MySQL/MariaDB and PostgreSQL list their sessions. SQLite has none, so there the check cannot be
    made and the script says so instead of staying silent about it.
    """
    url, _ = upgraded
    engine = _engine(url)
    holder = engine.connect()  # stands in for one of a running panel's pooled connections
    try:
        proc = _run(url, "--yes", check=False)
    finally:
        holder.close()
        engine.dispose()

    if engine.dialect.name == "sqlite":
        assert proc.returncode == 0
        assert "cannot tell" in proc.stdout
        return
    assert proc.returncode != 0
    assert "another session" in proc.stdout
    assert _revision(url) == OPENVPN_REVISION


def test_force_writes_even_with_another_connection_open(upgraded):
    url, _ = upgraded
    engine = _engine(url)
    holder = engine.connect()
    try:
        proc = _run(url, "--yes", "--force")
    finally:
        holder.close()
        engine.dispose()

    assert proc.returncode == 0
    assert _revision(url) == PREVIOUS_REVISION


def test_a_second_run_has_nothing_to_do_and_changes_nothing(upgraded):
    url, _ = upgraded
    _run(url, "--yes")
    before = _snapshot(url)

    proc = _run(url, "--yes", check=False)

    assert proc.returncode == 0
    assert "Nothing to do" in proc.stdout
    assert _snapshot(url) == before


def test_a_core_whose_config_has_no_instance_is_removed_without_touching_anything_else(upgraded):
    """A core with no instance owns no inbound: only its row goes, and the script must not trip on an empty list.

    The API never makes such a core (it requires an instance), so the seeded core's config is emptied in place.
    """
    url, _ = upgraded
    engine = _engine(url)
    with engine.begin() as conn:
        assignment = "= CAST(:p AS JSON)" if conn.dialect.name in ("mysql", "mariadb") else "= :p"
        conn.execute(
            text(f"UPDATE core_configs SET config {assignment} WHERE type = 'openvpn'"),
            {"p": json.dumps({"instances": [], "pki": {}})},
        )
    engine.dispose()
    inbounds_before = _rows(url, "SELECT id, tag FROM inbounds ORDER BY id")

    proc = _run(url, "--yes")

    assert proc.returncode == 0, proc.stdout
    assert _rows(url, "SELECT name FROM core_configs WHERE type = 'openvpn'") == []
    # No core claims the inbound any more, so it belongs to nothing and is kept: an empty instance list
    # must not make the script reach for anything else.
    assert _rows(url, "SELECT id, tag FROM inbounds ORDER BY id") == inbounds_before
    assert _revision(url) == PREVIOUS_REVISION
