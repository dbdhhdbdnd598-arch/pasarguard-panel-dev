"""``hosts.openvpn_endpoints``: one nullable JSON column, added without touching a row.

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

ENDPOINTS_REVISION = "a4f1c8d2e6b0"
PREVIOUS_HEAD = "7c1e4a9b3d02"
COLUMN = "openvpn_endpoints"
# A host as the previous head leaves it: (id, remark, address, port).
HOSTS_BEFORE = [(1, "Netherlands", "198.51.100.1", 1194), (2, "Germany", "203.0.113.9", None)]
ENDPOINTS = [{"address": "198.51.100.1", "port": 1194, "protocol": "udp"}]
MYSQL_IMAGE = "mysql:lts"
MYSQL_CONTAINER = "pasarguard-openvpn-endpoints-migration-test"


def _alembic_config(url: str | None = None) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(Path("app/db/migrations").resolve()))
    cfg.set_main_option("path_separator", "os")
    if url:
        cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return cfg


def _migration():
    path = next(Path("app/db/migrations/versions").glob(f"{ENDPOINTS_REVISION}_*.py"))
    spec = importlib.util.spec_from_file_location("openvpn_endpoints_migration", path)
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

    assert script.get_heads() == [ENDPOINTS_REVISION]
    assert script.get_revision(ENDPOINTS_REVISION).down_revision == PREVIOUS_HEAD


@pytest.mark.parametrize("url", ["mysql+pymysql://", "mysql+asyncmy://", "postgresql+psycopg://", "sqlite://"])
def test_the_upgrade_is_only_an_add_column(url):
    """Rendered offline, the upgrade is one ``ADD COLUMN``: no rewrite, no default, no rename, not NOT NULL.
    A column without NOT NULL is nullable, which is the point: every existing host reads as "no endpoints"."""
    statements = _offline_statements(url)

    assert len(statements) == 1, statements
    ddl = statements[0].upper()
    assert ddl.startswith("ALTER TABLE HOSTS ADD COLUMN"), ddl
    assert f"ADD COLUMN {COLUMN.upper()} JSON" in ddl, ddl
    for word in ("DROP", "RENAME", "DELETE", "UPDATE", "INSERT", "MODIFY", "ALTER COLUMN", "NOT NULL", "DEFAULT"):
        assert word not in ddl, ddl


# --- the real thing: upgrade, downgrade, upgrade ---


def _stamp_previous_head(engine: sa.Engine) -> None:
    """A database as the previous head of the chain leaves it: hosts in it, no endpoints column yet."""
    with engine.begin() as conn:
        # Named bind parameters, so the same statements run on SQLite and on MySQL.
        conn.execute(
            sa.text(
                "CREATE TABLE hosts ("
                "id INTEGER PRIMARY KEY, remark VARCHAR(256) NOT NULL, address VARCHAR(256), port INTEGER)"
            )
        )
        for host_id, remark, address, port in HOSTS_BEFORE:
            conn.execute(
                sa.text("INSERT INTO hosts (id, remark, address, port) VALUES (:id, :remark, :address, :port)"),
                {"id": host_id, "remark": remark, "address": address, "port": port},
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


def _hosts(engine: sa.Engine) -> list[tuple]:
    rows = _query(engine, sa.text(f"SELECT id, remark, address, port, {COLUMN} FROM hosts ORDER BY id"))
    # MySQL hands the JSON column back as text and SQLite as a decoded list; compare them the same way.
    import json

    normalised = []
    for host_id, remark, address, port, endpoints in rows:
        stored = json.loads(endpoints) if isinstance(endpoints, str) else endpoints
        normalised.append((host_id, remark, address, port, stored))
    return normalised


def _exercise(engine: sa.Engine) -> None:
    """Upgrade, downgrade, upgrade: the column comes and goes, and nothing else about a host moves."""
    _stamp_previous_head(engine)
    assert _query(engine, sa.text("SELECT version_num FROM alembic_version")) == [(PREVIOUS_HEAD,)]

    _run(engine, "upgrade", "head")

    assert _query(engine, sa.text("SELECT version_num FROM alembic_version")) == [(ENDPOINTS_REVISION,)]
    assert _columns(engine).count(COLUMN) == 1
    assert _hosts(engine) == [(*host, None) for host in HOSTS_BEFORE]

    with engine.begin() as conn:
        conn.execute(
            sa.text("UPDATE hosts SET openvpn_endpoints = :endpoints WHERE id = 1"),
            {"endpoints": '[{"address": "198.51.100.1", "port": 1194, "protocol": "udp"}]'},
        )
    assert _hosts(engine) == [(*HOSTS_BEFORE[0], ENDPOINTS), (*HOSTS_BEFORE[1], None)]

    _run(engine, "downgrade", PREVIOUS_HEAD)

    assert COLUMN not in _columns(engine)
    # Only the column goes: the host is still there, and the panel before this release reads it as a host
    # with no endpoints.
    assert _query(engine, sa.text("SELECT id, remark, address, port FROM hosts ORDER BY id")) == HOSTS_BEFORE

    _run(engine, "upgrade", "head")

    assert _columns(engine).count(COLUMN) == 1
    assert _hosts(engine) == [(*host, None) for host in HOSTS_BEFORE]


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
        # The image starts a temporary server during init and then restarts the real one, so "ping" coming
        # up once proves nothing; a query that lands over TCP does.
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
