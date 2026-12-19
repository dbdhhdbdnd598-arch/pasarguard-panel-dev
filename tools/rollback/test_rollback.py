"""Tests for the schema rollback script.

The script only matters on MySQL, so these run against a real MySQL database that has been through the panel
upgrade (URL below). Set it up from a pre-upgrade backup by starting the new panel image on it once.

The fixture copies that database into a scratch schema for each test, so the suite can be re-run.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy import text

sys.path.insert(0, str(Path(__file__).parent))
import rollback_schema
from dump_hosts import as_json_text, noise_settings_by_host_id

# A MySQL database that has been through the panel upgrade. Build one from a pre-upgrade backup by starting the
# newer panel image on it once (see README). Without it the suite has nothing to prove and is skipped.
URL = os.environ.get("ROLLBACK_TEST_URL", "")
SCRATCH = "rb_scratch"
ADMIN = os.environ.get("ROLLBACK_TEST_ADMIN_URL", "")

pytestmark = pytest.mark.skipif(not URL or not ADMIN, reason="set ROLLBACK_TEST_URL and ROLLBACK_TEST_ADMIN_URL to a migrated MySQL database")


@pytest.fixture(scope="session")
def engine():
    return sa.create_engine(URL)


@pytest.fixture
def db(engine):
    """A fresh copy of the migrated database in its own schema, with all tables of the source."""
    admin = sa.create_engine(ADMIN, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f"DROP DATABASE IF EXISTS {SCRATCH}"))
        c.execute(text(f"CREATE DATABASE {SCRATCH} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"))
        tables = [
            r[0]
            for r in c.execute(
                text("SELECT table_name FROM information_schema.tables WHERE table_schema='rb_migrated'")
            )
        ]
        for t in tables:
            c.execute(text(f"CREATE TABLE {SCRATCH}.{t} LIKE rb_migrated.{t}"))
            c.execute(text(f"INSERT INTO {SCRATCH}.{t} SELECT * FROM rb_migrated.{t}"))
    admin.dispose()
    scratch_url = URL.replace("/rb_migrated", f"/{SCRATCH}")
    yield scratch_url
    admin = sa.create_engine(ADMIN, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f"DROP DATABASE IF EXISTS {SCRATCH}"))
    admin.dispose()


def run(url, *extra, check=True):
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).parent / "rollback_schema.py"), "--url", url, *extra],
        capture_output=True,
        text=True,
        check=False,
    )
    if check:
        assert proc.returncode == 0, f"rc={proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    return proc


def snapshot(url):
    """Every business row of every table, as comparable Python objects."""
    eng = sa.create_engine(url)
    out, col_lists = {}, {}
    with eng.connect() as c:
        inspector = sa.inspect(c)
        for (t,) in c.execute(
            text("SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE() ORDER BY 1")
        ):
            out[t] = [tuple(r) for r in c.execute(text(f"SELECT * FROM `{t}`"))]
            col_lists[t] = [x["name"] for x in inspector.get_columns(t)]
    cols = col_lists.__getitem__  # column order as it was when the snapshot was taken
    eng.dispose()
    return out, cols


def test_check_only_mode_changes_nothing(db):
    before, _ = snapshot(db)
    proc = run(db)  # no --apply
    assert "Report only" in proc.stdout
    after, _ = snapshot(db)
    assert before == after
    assert "24b15fc6d09a" in proc.stdout


def test_rollback_returns_schema_the_previous_panel_needs_and_keeps_every_business_row(db):
    before, cols_before = snapshot(db)
    assert "certificate_sha256" in cols_before("nodes")
    assert "noise_settings" not in cols_before("hosts")
    assert any(r[1] == "NEW_after_upgrade" for r in before["users"])  # the post-upgrade user is there
    kent_before = next(r for r in before["users"] if r[1] == "kentrobot")

    run(db, "--apply")

    after, cols_after = snapshot(db)
    assert "certificate_sha256" not in cols_after("nodes")
    assert "noise_settings" in cols_after("hosts")
    assert "for_chat" not in cols_after("notification_reminders")
    assert "host_preferences" in cols_after("admins")  # the legacy build owns it: kept
    assert after["alembic_version"] == [("pengu_0003",)]
    # business rows survive, including those written after the upgrade
    assert len(before["users"]) >= 2 and any(r[1] == "NEW_after_upgrade" for r in before["users"])
    for table in ("users", "admins", "hosts", "node_user_usages"):
        assert len(after[table]) == len(before[table]), table
    assert any(r[1] == "NEW_after_upgrade" for r in after["users"])
    for t in (
        "admins",
        "node_user_usages",
        "user_hwids",
        "users_groups_association",
        "groups",
        "inbounds",
        "core_configs",
    ):
        assert after[t] == before[t], t
    # nodes: identical once the dropped (NULL) certificate_sha256 column is removed from the before picture
    idx_cert = cols_before("nodes").index("certificate_sha256")
    assert all(row[idx_cert] is None for row in before["nodes"])
    assert after["nodes"] == [r[:idx_cert] + r[idx_cert + 1 :] for r in before["nodes"]]
    # hosts: identical except for the restored (NULL) noise_settings column
    idx_noise = cols_after("hosts").index("noise_settings")
    assert all(row[idx_noise] is None for row in after["hosts"])
    assert [r[:idx_noise] + r[idx_noise + 1 :] for r in after["hosts"]] == before["hosts"]
    # traffic counter changed after the upgrade is intact
    kent_after = next(r for r in after["users"] if r[1] == "kentrobot")
    assert (
        kent_after[cols_after("users").index("used_traffic")] == kent_before[cols_before("users").index("used_traffic")]
    )
    # only the mtproto key left proxy_settings
    ub, ua = cols_before("users").index("proxy_settings"), cols_after("users").index("proxy_settings")
    for rb, ra in zip(before["users"], after["users"], strict=True):
        pb, pa = json.loads(rb[ub]), json.loads(ra[ua])
        pb.pop("mtproto", None)
        assert pa == pb


def test_refuses_a_database_that_is_not_in_the_migrated_state(db):
    eng = sa.create_engine(db)
    with eng.begin() as c:
        c.execute(text("UPDATE alembic_version SET version_num='something_else'"))
    eng.dispose()
    before, _ = snapshot(db)
    proc = run(db, "--apply", check=False)
    assert proc.returncode != 0
    assert "Refusing" in proc.stdout
    after, _ = snapshot(db)
    assert before == after


def test_second_run_is_a_no_op(db):
    run(db, "--apply")
    before, _ = snapshot(db)
    proc = run(db, "--apply", check=False)
    after, _ = snapshot(db)
    assert before == after
    assert "already" in proc.stdout.lower() or "Refusing" in proc.stdout


def test_drops_host_preferences_when_the_upgrade_added_it(db):
    # Simulate the generic case: the legacy build never created the column, so the upgrade did.
    eng = sa.create_engine(db)
    with eng.begin() as c:
        c.execute(text("ALTER TABLE admins DROP COLUMN host_preferences"))
    eng.dispose()
    run(db, "--apply")
    _, cols = snapshot(db)
    assert "host_preferences" not in cols("admins")


def test_restores_noise_settings_from_the_backup_when_hosts_had_values(db, tmp_path):
    dump = tmp_path / "pre.sql"
    dump.write_text(
        "CREATE TABLE `hosts` (\n  `id` bigint NOT NULL,\n  `remark` varchar(256),\n  `noise_settings` json,\n  `priority` int\n) ENGINE=InnoDB;\n"
        'INSERT INTO `hosts` VALUES (1,\'a\',\'{"xray":{"noises":[{"type":"rand"}]}}\',0),(2,\'b\',NULL,1);\n',
        encoding="utf-8",
    )
    run(db, "--apply", "--backup", str(dump))
    eng = sa.create_engine(db)
    with eng.connect() as c:
        rows = {r[0]: r[1] for r in c.execute(text("SELECT id, noise_settings FROM hosts ORDER BY id LIMIT 3"))}
    eng.dispose()
    assert json.loads(rows[1]) == {"xray": {"noises": [{"type": "rand"}]}}
    assert rows[2] is None
    assert rows[3] is None  # a host that did not exist before the upgrade stays NULL


def test_restores_reminder_flags_from_the_backup(db, tmp_path):
    eng = sa.create_engine(db)
    with eng.begin() as c:
        c.execute(
            text(
                "UPDATE settings SET notification_enable = JSON_SET(notification_enable, '$.days_left', false, '$.percentage_reached', false)"
            )
        )
    eng.dispose()
    dump = tmp_path / "pre.sql"
    dump.write_text(
        "CREATE TABLE `settings` (\n  `id` bigint NOT NULL,\n  `telegram` json,\n  `webhook` json,\n  `notification_settings` json,\n  `notification_enable` json,\n  `subscription` json,\n  `general` json,\n  `hwid` json,\n  `cleanup` json\n) ENGINE=InnoDB;\n"
        "INSERT INTO `settings` VALUES (1,'{}','{}','{}','{\"days_left\": true, \"percentage_reached\": false, \"user\": {\"create\": true}}','{}','{}','{}','{}');\n",
        encoding="utf-8",
    )
    run(db, "--apply", "--backup", str(dump))
    eng = sa.create_engine(db)
    with eng.connect() as c:
        raw = c.execute(text("SELECT notification_enable FROM settings WHERE id=1")).scalar_one()
    eng.dispose()
    value = json.loads(raw) if isinstance(raw, str) else raw
    assert value["days_left"] is True
    assert value["percentage_reached"] is False  # the customer's own choice, not a default
    # only the two reminder switches come from the dump; every other setting is the live one
    assert value["user"]["create"] is True
    assert set(value["user"]) >= {"create", "delete", "modify"}  # live keys kept, not replaced by the dump's
    assert "days_left_thresholds" not in value


def test_dump_parser_reads_real_and_escaped_values(tmp_path):
    # same shape as a real dump: one extended INSERT for every host, a doubled quote inside a value
    dump = tmp_path / "hosts.sql"
    dump.write_text(
        "CREATE TABLE `hosts` (\n  `id` bigint NOT NULL,\n  `remark` varchar(256),\n  `noise_settings` json,\n  `priority` int\n) ENGINE=InnoDB;\n"
        "INSERT INTO `hosts` VALUES (1,'it''s here','{}',0),(2,'plain',NULL,5);\n",
        encoding="utf-8",
    )
    parsed = noise_settings_by_host_id(dump)
    assert parsed == {1: "'{}'", 2: None}
    assert as_json_text(parsed[1]) == "{}"
    inner = {"xray": {"noises": [{"packet": "a'b", "type": "str"}, {"packet": "p(1),[2]"}]}}
    lit = "'" + json.dumps(inner).replace("\\", "\\\\").replace("'", "\\'") + "'"
    assert json.loads(as_json_text(lit)) == inner


def test_reads_settings_from_a_dump_whose_settings_table_is_followed_by_others(tmp_path):
    # Column order must come from the settings table alone. A dump lists every table after it, and reading
    # past the end of `settings` once produced 76 "columns" and the reminder switches were silently not restored.
    dump = tmp_path / "pre.sql"
    notification_enable = '{"days_left": true, "percentage_reached": false, "user": {"create": true}}'
    dump.write_text(
        "CREATE TABLE `settings` (\n  `id` bigint NOT NULL,\n  `telegram` json,\n  `webhook` json,\n"
        "  `notification_settings` json,\n  `notification_enable` json,\n  `subscription` json,\n"
        "  `general` json,\n  `hwid` json,\n  `cleanup` json\n) ENGINE=InnoDB;\n"
        "INSERT INTO `settings` VALUES (1,'{}','{}','{}','" + notification_enable + "','{}','{}','{}','{}');\n"
        "CREATE TABLE `temp_keys` (\n  `id` bigint NOT NULL,\n  `extra` json\n) ENGINE=InnoDB;\n"
        "CREATE TABLE `admins` (\n  `id` bigint NOT NULL,\n  `host_preferences` json\n) ENGINE=InnoDB;\n",
        encoding="utf-8",
    )
    switches = rollback_schema._dump_settings(dump)
    assert switches == json.loads(notification_enable)
    assert rollback_schema._dump_has_host_preferences(dump) is True
