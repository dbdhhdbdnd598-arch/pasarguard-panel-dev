"""``hosts.openvpn_endpoints`` is dropped and ``hosts.openvpn_overrides`` added, in one revision: the separate
endpoint list is gone, and in its place a host may hold the client's own settings, every one optional.

SQLite runs for real here. A real MySQL is used when docker is on the machine (the migration CI job covers the
other engines), so the upgrade, the downgrade and the second upgrade are all run against the server the
client's panel actually uses.
"""

import importlib.util
import shutil
import subprocess
import time
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory

DROP_REVISION = "df7a2e714abb"
PREVIOUS_HEAD = "a4f1c8d2e6b0"
COLUMN = "openvpn_endpoints"
NEW_COLUMN = "openvpn_overrides"
# A host as the previous head leaves it: (id, remark, address, port).
HOSTS_BEFORE = [(1, "Netherlands", "198.51.100.1", 1194), (2, "Germany", "203.0.113.9", None)]
ENDPOINTS = [{"address": "198.51.100.1", "port": 1195, "protocol": "udp"}]
MYSQL_IMAGE = "mysql:lts"
MYSQL_CONTAINER = "pasarguard-openvpn-host-overrides-migration-test"


def _alembic_config(url: str | None = None) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(Path("app/db/migrations").resolve()))
    cfg.set_main_option("path_separator", "os")
    if url:
        cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return cfg


def _migration():
    path = next(Path("app/db/migrations/versions").glob(f"{DROP_REVISION}_*.py"))
    spec = importlib.util.spec_from_file_location("openvpn_host_overrides_migration", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _offline_statements(url: str) -> list[str]:
    """The SQL the upgrade would send to that engine, without a server."""
    statements: list[str] = []

    def capture(sql, *args, **kwargs):
        statements.append(" ".join(str(sql).split()))

    engine = sa.create_mock_engine(url, executor=capture)
    with Operations.context(MigrationContext.configure(engine)):
        _migration().upgrade()
    return statements


def test_the_revision_is_linear_on_top_of_the_previous_single_head():
    script = ScriptDirectory.from_config(_alembic_config())

    assert script.get_revision(DROP_REVISION).down_revision == PREVIOUS_HEAD
    assert len(script.get_heads()) == 1


@pytest.mark.parametrize("url", ["mysql+pymysql://", "mysql+asyncmy://", "postgresql+psycopg://", "sqlite://"])
def test_the_upgrade_is_a_drop_and_an_add_and_nothing_else(url):
    """Rendered offline, the upgrade is one ``DROP COLUMN`` and one ``ADD COLUMN`` of a nullable JSON column:
    no row is rewritten, nothing is NOT NULL, no default."""
    statements = [s for s in _offline_statements(url) if s]
    joined = " ; ".join(statements).upper()

    assert f"ALTER TABLE HOSTS DROP COLUMN {COLUMN.upper()}" in joined, statements
    assert f"ALTER TABLE HOSTS ADD COLUMN {NEW_COLUMN.upper()} JSON" in joined, statements
    assert "NOT NULL" not in joined and "DEFAULT" not in joined, statements
    for word in ("RENAME", "DELETE", "UPDATE", "INSERT", "MODIFY", "ALTER COLUMN"):
        assert word not in joined, statements


# --- the real thing: upgrade, downgrade, upgrade ---


def _stamp_previous_head(engine: sa.Engine) -> None:
    """A database as the previous head of the chain leaves it: hosts in it, the endpoints column there."""
    with engine.begin() as conn:
        # Named bind parameters, so the same statements run on SQLite and on MySQL.
        conn.execute(
            sa.text(
                "CREATE TABLE hosts ("
                "id INTEGER PRIMARY KEY, remark VARCHAR(256) NOT NULL, address VARCHAR(256), port INTEGER, "
                "openvpn_endpoints JSON)"
            )
        )
        for host_id, remark, address, port in HOSTS_BEFORE:
            conn.execute(
                sa.text(
                    "INSERT INTO hosts (id, remark, address, port, openvpn_endpoints) "
                    "VALUES (:id, :remark, :address, :port, :endpoints)"
                ),
                {"id": host_id, "remark": remark, "address": address, "port": port, "endpoints": None},
            )
        conn.execute(sa.text("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)"))
        conn.execute(
            sa.text("INSERT INTO alembic_version (version_num) VALUES (:revision)"), {"revision": PREVIOUS_HEAD}
        )


def _run(engine: sa.Engine, step: str, revision: str) -> None:
    """One Alembic step over this engine's connection, the way the panel's own runner is driven in tests."""
    cfg = _alembic_config(engine.url.render_as_string(hide_password=False))
    with engine.connect() as conn:
        cfg.attributes["connection"] = conn
        getattr(command, step)(cfg, revision)


def _columns(engine: sa.Engine) -> list[str]:
    with engine.connect() as conn:
        return [column["name"] for column in sa.inspect(conn).get_columns("hosts")]


def _query(engine: sa.Engine, statement) -> list[tuple]:
    with engine.connect() as conn:
        return conn.execute(statement).all()


def _exercise(engine: sa.Engine) -> None:
    """Upgrade, downgrade, upgrade: the two columns come and go, and nothing else about a host moves."""
    _stamp_previous_head(engine)
    assert _query(engine, sa.text("SELECT version_num FROM alembic_version")) == [(PREVIOUS_HEAD,)]
    assert COLUMN in _columns(engine) and NEW_COLUMN not in _columns(engine)

    _run(engine, "upgrade", DROP_REVISION)

    assert _query(engine, sa.text("SELECT version_num FROM alembic_version")) == [(DROP_REVISION,)]
    assert COLUMN not in _columns(engine) and _columns(engine).count(NEW_COLUMN) == 1
    # Every host is still there, with its address and port, and reads as "no overrides".
    assert _query(engine, sa.text("SELECT id, remark, address, port FROM hosts ORDER BY id")) == HOSTS_BEFORE
    assert _query(engine, sa.text(f"SELECT {NEW_COLUMN} FROM hosts ORDER BY id")) == [(None,), (None,)]

    _run(engine, "downgrade", PREVIOUS_HEAD)

    assert _columns(engine).count(COLUMN) == 1 and NEW_COLUMN not in _columns(engine)
    assert _query(engine, sa.text("SELECT id, remark, address, port FROM hosts ORDER BY id")) == HOSTS_BEFORE

    _run(engine, "upgrade", DROP_REVISION)

    assert COLUMN not in _columns(engine) and _columns(engine).count(NEW_COLUMN) == 1
    assert _query(engine, sa.text("SELECT id, remark, address, port FROM hosts ORDER BY id")) == HOSTS_BEFORE


def test_sqlite_upgrade_downgrade_upgrade(tmp_path: Path):
    # A file, not ``sqlite://``: an in-memory database vanishes with the engine that made it.
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'panel.db'}")
    try:
        _exercise(engine)
    finally:
        engine.dispose()


# --- real MySQL ---


def _docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        subprocess.run(["docker", "info"], check=True, capture_output=True, timeout=30)
    except subprocess.CalledProcessError, subprocess.TimeoutExpired:
        return False
    return True


def _mysql_accepts(url: str) -> bool:
    try:
        engine = sa.create_engine(url, connect_args={"connect_timeout": 3})
        try:
            with engine.connect() as conn:
                conn.execute(sa.text("SELECT 1"))
        finally:
            engine.dispose()
    except sa.exc.OperationalError:
        return False
    return True


def _start_mysql() -> str:
    subprocess.run(["docker", "rm", "-f", MYSQL_CONTAINER], check=False, capture_output=True)
    subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            MYSQL_CONTAINER,
            "-p",
            "127.0.0.1::3306",
            "-e",
            "MYSQL_ROOT_PASSWORD=x",
            "-e",
            "MYSQL_DATABASE=pasarguard",
            MYSQL_IMAGE,
        ],
        check=True,
        capture_output=True,
    )
    for _ in range(120):
        bound = subprocess.run(
            ["docker", "port", MYSQL_CONTAINER, "3306/tcp"], check=False, capture_output=True, text=True
        ).stdout.strip()
        if bound:
            host, port = bound.rsplit(":", 1)
            url = f"mysql+pymysql://root:x@{host}:{port}/pasarguard"
            if _mysql_accepts(url):
                return url
        time.sleep(1)
    raise RuntimeError("the MySQL container never became ready")


@pytest.fixture
def mysql_engine():
    if not _docker_available():
        pytest.skip("docker is not available on this machine")
    engine = sa.create_engine(_start_mysql())
    try:
        yield engine
    finally:
        engine.dispose()
        subprocess.run(["docker", "rm", "-f", MYSQL_CONTAINER], check=False, capture_output=True)


def test_mysql_upgrade_downgrade_upgrade(mysql_engine):
    _exercise(mysql_engine)
