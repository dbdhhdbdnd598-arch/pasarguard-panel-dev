"""The OpenVPN core type migration: additive on every engine, and its downgrade removes only what it added.

SQLite runs for real here. The MySQL/MariaDB and PostgreSQL statements are captured from Alembic's
offline mode, which is as far as a unit test can go without those servers; the migration CI job runs
them for real on all five engines.
"""

import importlib.util
import io
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations

_MIGRATION = Path("app/db/migrations/versions/7c1e4a9b3d02_add_openvpn_core_type.py")
_PREVIOUS_HEAD = "24b15fc6d09a"
_ROWS_BEFORE = [(1, "Default", "xray"), (2, "Telegram", "mtproto"), (3, "Marzban", "singbox")]
_OPENVPN_ROW = (4, "OpenVPN", "openvpn")
# How the previous head's CREATE TABLE declares the column on each engine.
_COLUMN_DDL = {
    "sqlite": "type VARCHAR(7) DEFAULT 'xray' NOT NULL",
    "mysql": "type ENUM('xray','wg','mtproto','singbox') NOT NULL DEFAULT 'xray'",
}


def _migration():
    spec = importlib.util.spec_from_file_location("openvpn_core_type_migration", _MIGRATION)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sqlite_engine() -> sa.Engine:
    """A core_configs table exactly as the previous head's model creates it on SQLite."""
    engine = sa.create_engine("sqlite://")
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                f"CREATE TABLE core_configs (id INTEGER PRIMARY KEY, name VARCHAR(256) NOT NULL, {_COLUMN_DDL['sqlite']})"
            )
        )
        conn.execute(
            sa.text(
                "INSERT INTO core_configs (id, name, type) VALUES (1, 'Default', 'xray'), (2, 'Telegram', 'mtproto'), "
                "(3, 'Marzban', 'singbox')"
            )
        )
    return engine


def _run_sqlite(engine: sa.Engine, step: str) -> list[str]:
    """Run one migration step on SQLite and return the statements it sent."""
    statements: list[str] = []

    def capture(conn, cursor, statement, parameters, context, executemany):
        statements.append(" ".join(statement.split()))

    with engine.begin() as conn:
        sa.event.listen(conn, "before_cursor_execute", capture)
        try:
            with Operations.context(MigrationContext.configure(conn)):
                getattr(_migration(), step)()
        finally:
            sa.event.remove(conn, "before_cursor_execute", capture)
    return statements


class _OfflineConnection:
    """What Alembic hands a migration in `--sql` mode: a dialect, and an execute that only records."""

    def __init__(self, url: str):
        self.dialect = sa.create_mock_engine(url, executor=lambda sql, *args, **kwargs: None).dialect
        self.buffer = io.StringIO()

    def execute(self, clause, *args, **kwargs):
        self.buffer.write(" ".join(str(clause).split()) + ";\n")


def _offline_statements(url: str, step: str) -> list[str]:
    """The SQL the migration step would send to that engine, in order, without a server."""
    connection = _OfflineConnection(url)
    context = MigrationContext.configure(connection, opts={"as_sql": True, "output_buffer": connection.buffer})
    with Operations.context(context):
        getattr(_migration(), step)()
    return [line.strip() for line in connection.buffer.getvalue().splitlines() if line.strip()]


def _rows(engine: sa.Engine) -> list[tuple]:
    with engine.connect() as conn:
        return conn.execute(sa.text("SELECT id, name, type FROM core_configs ORDER BY id")).all()


def test_revision_is_linear_on_top_of_the_previous_single_head():
    module = _migration()
    assert module.revision != module.down_revision
    assert module.down_revision == _PREVIOUS_HEAD


def test_sqlite_upgrade_changes_no_data_and_sends_no_statement():
    engine = _sqlite_engine()

    statements = _run_sqlite(engine, "upgrade")

    assert _rows(engine) == _ROWS_BEFORE
    # SQLite keeps the enum as text with no value list, so there is nothing to widen.
    assert statements == []


def test_sqlite_stores_the_new_value_after_the_upgrade():
    engine = _sqlite_engine()
    _run_sqlite(engine, "upgrade")

    with engine.begin() as conn:
        conn.execute(sa.text("INSERT INTO core_configs (id, name, type) VALUES (4, 'OpenVPN', 'openvpn')"))

    assert _rows(engine) == [*_ROWS_BEFORE, _OPENVPN_ROW]


def test_sqlite_downgrade_refuses_while_an_openvpn_core_exists():
    engine = _sqlite_engine()
    _run_sqlite(engine, "upgrade")
    with engine.begin() as conn:
        conn.execute(sa.text("INSERT INTO core_configs (id, name, type) VALUES (4, 'OpenVPN', 'openvpn')"))

    with pytest.raises(RuntimeError, match="1 OpenVPN core"):
        _run_sqlite(engine, "downgrade")
    assert _rows(engine) == [*_ROWS_BEFORE, _OPENVPN_ROW]


def test_sqlite_downgrade_leaves_every_row_untouched():
    engine = _sqlite_engine()
    _run_sqlite(engine, "upgrade")

    statements = _run_sqlite(engine, "downgrade")

    assert _rows(engine) == _ROWS_BEFORE
    # Only the guard is sent; SQLite has no value list to narrow.
    assert statements == ["SELECT COUNT(*) FROM core_configs WHERE type = 'openvpn'"]


def test_sqlite_downgrade_passes_when_the_table_does_not_exist_yet():
    # Walking the chain back below 6d0f9e5f2b87 reaches a database without core_configs: nothing can
    # hold an OpenVPN core, so the downgrade must go through instead of stopping on the missing table.
    engine = sa.create_engine("sqlite://")

    # The guard is attempted; it is its failure that shows the table is absent. Nothing else is sent.
    assert _run_sqlite(engine, "downgrade") == ["SELECT COUNT(*) FROM core_configs WHERE type = 'openvpn'"]


@pytest.mark.parametrize("url", ["mysql+pymysql://", "mysql+asyncmy://"])
def test_mysql_upgrade_is_one_alter_that_only_widens_the_enum(url):
    statements = _offline_statements(url, "upgrade")

    assert len(statements) == 1
    ddl = statements[0].upper()
    assert ddl.startswith("ALTER TABLE CORE_CONFIGS MODIFY")
    for word in ("DROP", "RENAME", "DELETE", "UPDATE", "INSERT", "TRUNCATE"):
        assert word not in ddl
    # An ENUM's stored value is its position: earlier values keep their order and the new one is appended.
    positions = [statements[0].index(f"'{value}'") for value in ("xray", "wg", "mtproto", "singbox", "openvpn")]
    assert positions == sorted(positions)
    assert "NOT NULL" in ddl and "DEFAULT 'XRAY'" in ddl


def test_mariadb_upgrade_is_the_same_single_alter():
    assert len(_offline_statements("mysql+pymysql://", "upgrade")) == 1


def test_postgres_upgrade_only_adds_the_value():
    statements = _offline_statements("postgresql+psycopg://", "upgrade")

    assert statements == ["ALTER TYPE coretype ADD VALUE IF NOT EXISTS 'openvpn';"]


def test_postgres_downgrade_leaves_the_type_as_it_is():
    # PostgreSQL cannot drop an enum value, and rebuilding the type would rewrite the column.
    # Nothing is read and nothing is altered, so it is the one engine whose downgrade renders offline.
    assert _offline_statements("postgresql+psycopg://", "downgrade") == []


@pytest.mark.parametrize("url", ["mysql+pymysql://", "mysql+asyncmy://"])
def test_downgrade_refuses_to_be_rendered_offline_instead_of_crashing(url):
    # MySQL's guard has to read a row count, which Alembic's offline bind cannot return.
    with pytest.raises(RuntimeError, match="cannot be rendered as an offline script"):
        _offline_statements(url, "downgrade")
