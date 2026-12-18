#!/usr/bin/env python3
"""Return an upgraded PasarGuard database to the schema the previous panel image starts on, keeping every row.

Starting the newer panel rewrote the schema in five places. The previous image refuses to start on that
schema, so going back normally means restoring a backup and losing everything written since the upgrade.
This reverses only those five changes in place:

    nodes.certificate_sha256            column dropped
    hosts.noise_settings                column restored (NULL, or refilled from the pre-upgrade dump)
    notification_reminders.for_chat     column dropped, together with rows marked as chat reminders
    settings.notification_enable        the four chat-reminder keys removed
    users.proxy_settings                the "mtproto" object removed

admins.host_preferences is dropped only when the upgrade added it, which is read from the pre-upgrade
dump: present there means the previous image owns it and it is kept. With a dump, the reminder switches
(days_left, percentage_reached) are also put back to the value they had before the upgrade.

ids, traffic counters and everything written after the upgrade are untouched. The schema is then stamped
"pengu_0003".

The panel must be stopped. Try it on a copy first.

    python rollback_schema.py --url mysql+pymysql://root:pass@127.0.0.1:3306/pasarguard --backup pre.sql
    python rollback_schema.py --url mysql+pymysql://root:pass@127.0.0.1:3306/pasarguard --backup pre.sql --apply
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import sqlalchemy as sa
from dump_hosts import as_json_text, noise_settings_by_host_id
from sqlalchemy import text

MIGRATED_REVISION = "24b15fc6d09a"
TARGET_REVISION = "pengu_0003"
CHAT_KEYS = ("days_left", "percentage_reached", "days_left_thresholds", "percentage_reached_thresholds")
REMINDER_SWITCHES = ("days_left", "percentage_reached")
REQUIRED_TABLES = ("admins", "hosts", "nodes", "settings", "users", "alembic_version")
SCHEMA_STEPS = (
    "drop nodes.certificate_sha256",
    "restore hosts.noise_settings",
    "drop notification_reminders.for_chat",
    "drop admins.host_preferences",
)


def _tables(conn: sa.Connection) -> set[str]:
    return set(sa.inspect(conn).get_table_names())


def _columns(conn: sa.Connection, table: str) -> list[str]:
    return [c["name"] for c in sa.inspect(conn).get_columns(table)]


def _as_obj(value) -> dict:
    if isinstance(value, (str, bytes)):
        value = json.loads(value)
    return value if isinstance(value, dict) else {}


def _revision(conn: sa.Connection) -> str | None:
    rows = conn.execute(text("SELECT version_num FROM alembic_version")).scalars().all()
    return rows[0] if len(rows) == 1 else None


def _dump_settings(dump: Path) -> dict | None:
    """notification_enable as stored before the upgrade, or None when the dump has no settings row."""
    text_dump = dump.read_text(encoding="utf-8", errors="surrogateescape")
    start = text_dump.find("INSERT INTO `settings` VALUES (")
    if start < 0:
        return None
    header_end = text_dump.find("CREATE TABLE `settings` (")
    if header_end < 0:
        return None
    table_end = text_dump.find("\n)", header_end)
    columns = [line.split("`")[1] for line in text_dump[header_end:table_end].splitlines() if line.startswith("  `")]
    if "notification_enable" not in columns:
        return None
    from dump_hosts import _split_rows

    # parse only the settings statement
    lines = text_dump[start:].splitlines(keepends=True)
    body = lines[0]
    i = 1
    while not body.rstrip().endswith(";") and i < len(lines):
        body += lines[i]
        i += 1
    body = body[body.index("VALUES ") + len("VALUES ") :]
    rows = _split_rows(body)
    if not rows or len(rows[0]) != len(columns):
        return None
    token = rows[0][columns.index("notification_enable")].strip()
    if token.upper() == "NULL":
        return {}
    return _as_obj(as_json_text(token))


def _dump_has_host_preferences(dump: Path) -> bool | None:
    text_dump = dump.read_text(encoding="utf-8", errors="surrogateescape")
    header = text_dump.find("CREATE TABLE `admins` (")
    if header < 0:
        return None
    end = text_dump.find("\n)", header)
    return "host_preferences" in [
        line.split("`")[1] for line in text_dump[header:end].splitlines() if line.startswith("  `")
    ]


def _describe(conn: sa.Connection, dump: Path | None) -> dict:
    cols = {t: _columns(conn, t) for t in ("admins", "hosts", "nodes", "notification_reminders") if t in _tables(conn)}
    mtproto = conn.execute(
        text("SELECT COUNT(*) FROM users WHERE JSON_CONTAINS_PATH(proxy_settings, 'one', '$.mtproto')")
    ).scalar_one()
    return {
        "drop nodes.certificate_sha256": "certificate_sha256" in cols["nodes"],
        "restore hosts.noise_settings": "noise_settings" not in cols["hosts"],
        "drop notification_reminders.for_chat": "for_chat" in cols["notification_reminders"],
        "chat reminder rows deleted": (
            conn.execute(text("SELECT COUNT(*) FROM notification_reminders WHERE for_chat = 1")).scalar_one()
            if "for_chat" in cols["notification_reminders"]
            else 0
        ),
        "settings rows with chat-reminder keys": sum(
            1
            for (v,) in conn.execute(text("SELECT notification_enable FROM settings"))
            if any(k in _as_obj(v) for k in CHAT_KEYS)
        ),
        "users with mtproto settings": mtproto,
        "drop admins.host_preferences": bool(
            dump
            and dump.exists()
            and _dump_has_host_preferences(dump) is False
            and "host_preferences" in cols["admins"]
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", required=True, help="SQLAlchemy URL of the database (MySQL)")
    parser.add_argument("--backup", type=Path, help="pre-upgrade mysqldump (.sql)")
    parser.add_argument("--apply", action="store_true", help="change the database (default: report only)")
    args = parser.parse_args()
    dump: Path | None = args.backup

    engine = sa.create_engine(args.url)
    try:
        # Read phase: report what is there. Its transaction is rolled back when the connection closes.
        with engine.connect() as conn:
            if conn.dialect.name not in ("mysql", "mariadb"):
                print(f"Refusing: only MySQL/MariaDB are supported, this is {conn.dialect.name}. Nothing was changed.")
                return 2
            missing = [t for t in REQUIRED_TABLES if t not in _tables(conn)]
            if missing:
                print(
                    f"Refusing: not a PasarGuard database (missing tables: {', '.join(missing)}). Nothing was changed."
                )
                return 2
            revision = _revision(conn)
            todo = _describe(conn, dump)

        print(f"current revision : {revision}")
        print(f"target revision  : {TARGET_REVISION}")
        for name, value in todo.items():
            shown = value if type(value) is int else ("yes" if value else "no")
            print(f"{name:38s}: {shown}")

        schema_work = [k for k in todo if k.startswith(("drop", "restore")) and todo[k]]
        if revision == TARGET_REVISION and not schema_work:
            print("\nNothing to do: the database is already on the previous schema.")
            return 0
        if not args.apply:
            print("\nReport only. Add --apply to roll back.")
            return 0
        if revision != MIGRATED_REVISION:
            print(f"\nRefusing: expected revision {MIGRATED_REVISION}, found {revision!r}. Nothing was changed.")
            return 2

        # Write phase: a fresh connection, so the whole rollback is one transaction on a clean session.
        with engine.begin() as conn:
            if revision != _revision(conn):
                print(f"\nRefusing: the revision changed to {_revision(conn)!r} while reporting. Nothing was changed.")
                return 2
            switches = _dump_settings(dump) if (dump and dump.exists()) else None

            if todo["drop nodes.certificate_sha256"]:
                conn.execute(text("ALTER TABLE nodes DROP COLUMN certificate_sha256"))
                print("dropped nodes.certificate_sha256")
            if todo["restore hosts.noise_settings"]:
                conn.execute(text("ALTER TABLE hosts ADD COLUMN noise_settings JSON NULL"))
                filled = 0
                if dump:
                    for host_id, literal in noise_settings_by_host_id(dump).items():
                        if literal is None:
                            continue
                        conn.execute(
                            text("UPDATE hosts SET noise_settings = CAST(:v AS JSON) WHERE id = :id"),
                            {"v": as_json_text(literal), "id": host_id},
                        )
                        filled += 1
                print(f"restored hosts.noise_settings ({filled} hosts refilled from the dump)")
            if todo["drop notification_reminders.for_chat"]:
                conn.execute(text("DELETE FROM notification_reminders WHERE for_chat = 1"))
                conn.execute(text("ALTER TABLE notification_reminders DROP COLUMN for_chat"))
                print(
                    f"dropped notification_reminders.for_chat ({todo['chat reminder rows deleted']} chat reminders deleted)"
                )
            changed_settings = 0
            for row_id, raw in conn.execute(text("SELECT id, notification_enable FROM settings")).all():
                value = _as_obj(raw)
                next_value = {k: v for k, v in value.items() if k not in CHAT_KEYS}
                for key in REMINDER_SWITCHES:
                    if switches is not None and key in switches:
                        next_value[key] = switches[key]
                if next_value != value:
                    conn.execute(
                        text("UPDATE settings SET notification_enable = CAST(:v AS JSON) WHERE id = :id"),
                        {"v": json.dumps(next_value), "id": row_id},
                    )
                    changed_settings += 1
            print(f"settings.notification_enable: chat-reminder keys removed on {changed_settings} row(s)")
            if todo["users with mtproto settings"]:
                conn.execute(
                    text(
                        "UPDATE users SET proxy_settings = JSON_REMOVE(proxy_settings, '$.mtproto') "
                        "WHERE JSON_CONTAINS_PATH(proxy_settings, 'one', '$.mtproto')"
                    )
                )
                print(f"removed mtproto settings from {todo['users with mtproto settings']} users")
            if todo["drop admins.host_preferences"]:
                conn.execute(text("ALTER TABLE admins DROP COLUMN host_preferences"))
                print("dropped admins.host_preferences (the upgrade had added it)")
            conn.execute(text("UPDATE alembic_version SET version_num = :rev"), {"rev": TARGET_REVISION})
            print(f"stamped revision {TARGET_REVISION}")

        # Verify on a third, fresh connection: DDL is not transactional on MySQL, so read what is really there.
        with engine.connect() as conn:
            left = [k for k in SCHEMA_STEPS if _describe(conn, dump)[k]]
            revision = _revision(conn)
            mtproto_left = _describe(conn, dump)["users with mtproto settings"]
        print()
        if left or mtproto_left or revision != TARGET_REVISION:
            print(f"INCOMPLETE: still to do {left or []}, {mtproto_left} users with mtproto, revision {revision}.")
            print("Do NOT start the previous image on this database.")
            return 1
        print("Rollback complete. The previous panel image can be started on this database.")
        return 0
    finally:
        engine.dispose()


if __name__ == "__main__":
    sys.exit(main())
