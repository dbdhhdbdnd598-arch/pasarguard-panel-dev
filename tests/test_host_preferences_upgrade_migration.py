from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

HOST_PREFERENCES_REVISION = "371e11d28367"
LEGACY_REVISION = "pengu_0003"


def _alembic_config() -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(Path("app/db/migrations").resolve()))
    cfg.set_main_option("path_separator", "os")
    return cfg


# The chain is linear, so it has exactly one head, whatever the latest migration is.
_HEADS = ScriptDirectory.from_config(_alembic_config()).get_heads()
assert len(_HEADS) == 1, _HEADS
HEAD = _HEADS[0]


def _create_minimal_pre_dev_schema(conn: sa.Connection) -> None:
    conn.exec_driver_sql("CREATE TABLE settings (id INTEGER PRIMARY KEY, notification_enable JSON)")
    conn.exec_driver_sql("INSERT INTO settings (id, notification_enable) VALUES (1, '{}')")
    # Upstream's migration after 47b25ecf931d indexes this table on these columns; a real database has them.
    conn.exec_driver_sql(
        "CREATE TABLE notification_reminders "
        "(id INTEGER PRIMARY KEY, user_id INTEGER, type VARCHAR(15), threshold INTEGER, for_chat BOOLEAN)"
    )
    conn.exec_driver_sql("CREATE TABLE nodes (id INTEGER PRIMARY KEY, name VARCHAR(256))")
    conn.exec_driver_sql(
        "CREATE TABLE hosts (id INTEGER PRIMARY KEY, remark VARCHAR(256), noise_settings JSON, fragment_settings JSON)"
    )
    conn.exec_driver_sql(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR(34), note VARCHAR(500), proxy_settings JSON)"
    )
    conn.exec_driver_sql("INSERT INTO users (id, username, note, proxy_settings) VALUES (1, 'alice', 'vip', '{}')")
    conn.exec_driver_sql("CREATE TABLE admins (id INTEGER PRIMARY KEY, username VARCHAR(34))")
    conn.exec_driver_sql("CREATE TABLE next_plans (id INTEGER PRIMARY KEY, user_id INTEGER)")


def _upgrade_from(conn: sa.Connection, revision: str) -> Config:
    cfg = _alembic_config()
    cfg.attributes["connection"] = conn
    conn.exec_driver_sql("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)")
    conn.exec_driver_sql("INSERT INTO alembic_version (version_num) VALUES (?)", (revision,))
    conn.commit()
    command.upgrade(cfg, "head")
    return cfg


def test_upgrade_from_legacy_revision_keeps_saved_preferences_and_runs_dev_migrations():
    engine = sa.create_engine("sqlite://")
    with engine.connect() as conn:
        _create_minimal_pre_dev_schema(conn)
        # State left by the legacy build: the column with operator data, plus its own tables.
        conn.exec_driver_sql("ALTER TABLE admins ADD COLUMN host_preferences JSON")
        conn.exec_driver_sql(
            "INSERT INTO admins (id, username, host_preferences) VALUES (1, 'op1', ?)",
            ('{"hosts":{"1":{"remark":"Custom","enabled":false}}}',),
        )
        conn.exec_driver_sql("CREATE TABLE pengu_traffic_baskets (id INTEGER PRIMARY KEY, name VARCHAR(64))")
        conn.exec_driver_sql("INSERT INTO pengu_traffic_baskets (id, name) VALUES (1, 'left alone')")
        conn.exec_driver_sql("CREATE TABLE pengu_admin_baskets (id INTEGER PRIMARY KEY, data_limit BIGINT)")

        _upgrade_from(conn, LEGACY_REVISION)

        assert conn.exec_driver_sql("SELECT version_num FROM alembic_version").scalars().all() == [HEAD]
        assert conn.exec_driver_sql("SELECT host_preferences FROM admins WHERE id = 1").scalar_one() == (
            '{"hosts":{"1":{"remark":"Custom","enabled":false}}}'
        )
        assert conn.exec_driver_sql("SELECT name FROM pengu_traffic_baskets").scalars().all() == ["left alone"]
        # The dev migrations that the legacy branch never had still run.
        assert '"mtproto"' in conn.exec_driver_sql("SELECT proxy_settings FROM users WHERE id = 1").scalar_one()
        assert "noise_settings" not in {c["name"] for c in sa.inspect(conn).get_columns("hosts")}
        assert "certificate_sha256" in {c["name"] for c in sa.inspect(conn).get_columns("nodes")}
        assert "for_chat" in {c["name"] for c in sa.inspect(conn).get_columns("notification_reminders")}
    engine.dispose()


def test_upgrade_from_pre_dev_revision_adds_the_column_once():
    engine = sa.create_engine("sqlite://")
    with engine.connect() as conn:
        _create_minimal_pre_dev_schema(conn)
        conn.exec_driver_sql("INSERT INTO admins (id, username) VALUES (1, 'op1')")

        _upgrade_from(conn, "1a2b3c4d5e6f")

        assert conn.exec_driver_sql("SELECT version_num FROM alembic_version").scalars().all() == [HEAD]
        admin_cols = [c["name"] for c in sa.inspect(conn).get_columns("admins")]
        assert admin_cols.count("host_preferences") == 1
        assert conn.exec_driver_sql("SELECT host_preferences FROM admins WHERE id = 1").scalar_one() is None
    engine.dispose()


def test_downgrade_beyond_host_preferences_drops_the_column():
    engine = sa.create_engine("sqlite://")
    with engine.connect() as conn:
        _create_minimal_pre_dev_schema(conn)
        cfg = _upgrade_from(conn, "1a2b3c4d5e6f")

        command.downgrade(cfg, HOST_PREFERENCES_REVISION)
        assert "host_preferences" in {c["name"] for c in sa.inspect(conn).get_columns("admins")}
        command.downgrade(cfg, "47b25ecf931d")
        assert "host_preferences" not in {c["name"] for c in sa.inspect(conn).get_columns("admins")}
    engine.dispose()


@pytest.mark.parametrize("revision_id", ["pengu_0001", "pengu_0002", "pengu_0003"])
def test_legacy_revisions_change_nothing_on_their_own(revision_id):
    engine = sa.create_engine("sqlite://")
    with engine.connect() as conn:
        _create_minimal_pre_dev_schema(conn)
        conn.exec_driver_sql("INSERT INTO admins (id, username) VALUES (1, 'op1')")
        cfg = _alembic_config()
        cfg.attributes["connection"] = conn
        conn.exec_driver_sql("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)")
        conn.exec_driver_sql("INSERT INTO alembic_version (version_num) VALUES ('1a2b3c4d5e6f')")
        conn.commit()
        before = sorted(r[0] for r in sa.inspect(conn).get_table_names())

        command.upgrade(cfg, revision_id)

        after = sorted(r[0] for r in sa.inspect(conn).get_table_names())
        assert after == before
        assert [c["name"] for c in sa.inspect(conn).get_columns("admins")] == ["id", "username"]
        assert conn.exec_driver_sql("SELECT version_num FROM alembic_version").scalars().all() == [revision_id]
    engine.dispose()
