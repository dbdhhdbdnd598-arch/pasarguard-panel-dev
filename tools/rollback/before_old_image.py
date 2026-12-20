#!/usr/bin/env python3
"""Prepare a PasarGuard database for the previous panel image after it was run with OpenVPN.

The image that has no OpenVPN refuses to start on such a database twice over: its alembic does not know
revision 7c1e4a9b3d02, and its CoreType enum has no ``openvpn`` member, so reading core_configs raises
LookupError. This removes only what is OpenVPN's and stamps the previous revision:

    inbounds and hosts      every inbound whose tag is an OpenVPN core's instance, and the hosts on it
    groups                   those left with no inbound once those are gone
    core_configs             every row of type openvpn
    users.proxy_settings     the "openvpn" object of every user; the rest of the settings is kept
    alembic_version          set to 24b15fc6d09a

The enum value itself is left in place: neither MySQL's ENUM nor PostgreSQL's TYPE needs it removed, and the
previous image does not care that it is there.

Users are never deleted. A user whose only group was removed keeps its row, traffic and every other setting;
it is listed so the operator knows it has no group left.

The panel must be stopped. Try it on a copy first.

    python before_old_image.py --url mysql+pymysql://root:pass@127.0.0.1:3306/pasarguard
    python before_old_image.py --url mysql+pymysql://root:pass@127.0.0.1:3306/pasarguard --yes
"""

from __future__ import annotations

import argparse
import json
import sys

import sqlalchemy as sa
from sqlalchemy import text

OPENVPN_REVISION = "7c1e4a9b3d02"
PREVIOUS_REVISION = "24b15fc6d09a"
REQUIRED_TABLES = (
    "alembic_version",
    "core_configs",
    "groups",
    "hosts",
    "inbounds",
    "inbounds_groups_association",
    "users",
    "users_groups_association",
)


def _revision(conn: sa.Connection) -> str | None:
    rows = conn.execute(text("SELECT version_num FROM alembic_version")).scalars().all()
    return rows[0] if len(rows) == 1 else None


def _tables(conn: sa.Connection) -> set[str]:
    return set(sa.inspect(conn).get_table_names())


def _q(conn: sa.Connection, identifier: str) -> str:
    """Quote an identifier the way this engine needs: ``groups`` is reserved on MySQL, plain elsewhere."""
    return conn.dialect.identifier_preparer.quote(identifier)


def _as_obj(value) -> dict:
    if isinstance(value, (str, bytes)):
        value = json.loads(value)
    return value if isinstance(value, dict) else {}


def _openvpn_cores(conn: sa.Connection) -> list[tuple[int, str, list[str]]]:
    """Every OpenVPN core as (id, name, instance tags). An instance is one server, so each tag is an inbound."""
    cores = []
    for core_id, name, config in conn.execute(
        text("SELECT id, name, config FROM core_configs WHERE type = 'openvpn' ORDER BY id")
    ):
        tags = [
            instance["tag"]
            for instance in _as_obj(config).get("instances") or []
            if isinstance(instance, dict) and isinstance(instance.get("tag"), str)
        ]
        cores.append((core_id, name, tags))
    return cores


def _footprint(conn: sa.Connection) -> dict:
    cores = _openvpn_cores(conn)
    tags = sorted({tag for _, _, core_tags in cores for tag in core_tags})
    inbounds = (
        conn.execute(
            text("SELECT id, tag FROM inbounds WHERE tag IN :tags ORDER BY id").bindparams(
                sa.bindparam("tags", expanding=True)
            ),
            {"tags": tags},
        ).all()
        if tags
        else []
    )
    inbound_ids = [inbound_id for inbound_id, _ in inbounds]
    hosts = (
        conn.execute(
            text("SELECT id, remark FROM hosts WHERE inbound_tag IN :tags ORDER BY id").bindparams(
                sa.bindparam("tags", expanding=True)
            ),
            {"tags": tags},
        ).all()
        if tags
        else []
    )
    # A group is an OpenVPN group when every inbound it has is one of these; it has nothing left afterwards.
    group_links = (
        conn.execute(
            text(
                "SELECT group_id, inbound_id FROM inbounds_groups_association "
                "WHERE group_id IN (SELECT group_id FROM inbounds_groups_association WHERE inbound_id IN :ids) "
                "ORDER BY group_id, inbound_id"
            ).bindparams(sa.bindparam("ids", expanding=True)),
            {"ids": inbound_ids},
        ).all()
        if inbound_ids
        else []
    )
    links_by_group: dict[int, list[int]] = {}
    for group_id, inbound_id in group_links:
        links_by_group.setdefault(group_id, []).append(inbound_id)
    openvpn_inbound_ids = set(inbound_ids)
    emptied_groups = sorted(
        group_id for group_id, linked in links_by_group.items() if set(linked) <= openvpn_inbound_ids
    )
    group_names = (
        dict(
            conn.execute(
                text(f"SELECT id, name FROM {_q(conn, 'groups')} WHERE id IN :ids ORDER BY id").bindparams(
                    sa.bindparam("ids", expanding=True)
                ),
                {"ids": emptied_groups},
            ).all()
        )
        if emptied_groups
        else {}
    )
    orphaned_users = (
        [
            (user_id, username)
            for user_id, username in conn.execute(
                text(
                    "SELECT u.id, u.username FROM users u "
                    "WHERE u.id IN (SELECT user_id FROM users_groups_association WHERE groups_id IN :groups) "
                    "AND u.id NOT IN ("
                    "  SELECT user_id FROM users_groups_association WHERE groups_id NOT IN :groups"
                    ") ORDER BY u.id"
                ).bindparams(sa.bindparam("groups", expanding=True)),
                {"groups": emptied_groups},
            )
        ]
        if emptied_groups
        else []
    )
    users_with_credentials = conn.execute(
        text("SELECT id, username FROM users WHERE " + _json_has_credentials(conn) + " ORDER BY id")
    ).all()
    return {
        "cores": cores,
        "inbounds": inbounds,
        "hosts": hosts,
        "emptied_groups": [(group_id, group_names.get(group_id, "?")) for group_id in emptied_groups],
        "orphaned_users": orphaned_users,
        "users_with_credentials": users_with_credentials,
    }


def _json_has_credentials(conn: sa.Connection) -> str:
    """A WHERE fragment that is true when a user holds OpenVPN credentials: a username or a password.

    Every user of the new panel carries an "openvpn" object, with JSON nulls for those who never had access.
    Only the credentials are OpenVPN's; the empty placeholder is left alone so those users' rows stay
    byte-identical. The previous image ignores a key it does not know.

    A JSON null is not a credential and is not SQL NULL either: MySQL and PostgreSQL hand it back as a
    value, so each engine needs its own test for "there and not null".
    """
    dialect = conn.dialect.name
    if dialect in ("mysql", "mariadb"):
        # JSON_TYPE gives 'NULL' for a JSON null and SQL NULL for a missing path: both must be excluded.
        present = "JSON_CONTAINS_PATH(proxy_settings, 'one', '$.openvpn')"
        field = "JSON_UNQUOTE(JSON_EXTRACT(proxy_settings, '$.openvpn.%s'))"
        has = "(JSON_TYPE(JSON_EXTRACT(proxy_settings, '$.openvpn.%s')) NOT IN ('NULL'))"
    elif dialect == "postgresql":
        present = "proxy_settings ? 'openvpn'"
        field = "proxy_settings->'openvpn'->>'%s'"
        has = "(proxy_settings->'openvpn'->>'%s') IS NOT NULL"  # ->> turns a JSON null into SQL NULL
    else:
        present = "json_extract(proxy_settings, '$.openvpn') IS NOT NULL"
        field = "json_extract(proxy_settings, '$.openvpn.%s')"
        has = "json_extract(proxy_settings, '$.openvpn.%s') IS NOT NULL"  # SQLite does the same for a JSON null
    return f"{present} AND (({has % 'username'} AND {field % 'username'} <> '') OR ({has % 'password'} AND {field % 'password'} <> ''))"


def _set_json(conn: sa.Connection, table: str, column: str) -> str:
    """The SET clause that stores a JSON value in ``column``, as JSON on every engine.

    MySQL rejects a string that is not cast, and would otherwise store it as a JSON string literal.
    """
    assignment = f"{column} = CAST(:p AS JSON)" if conn.dialect.name in ("mysql", "mariadb") else f"{column} = :p"
    return f"UPDATE {table} SET {assignment} WHERE id = :id"


def _panel_is_running(conn: sa.Connection) -> bool:
    """True when some other session has this database open: a running panel keeps its pooled connections.

    MySQL/MariaDB and PostgreSQL list their sessions. SQLite keeps none, so there this is always False
    and the caller says that the check could not be made.
    """
    if conn.dialect.name in ("mysql", "mariadb"):
        rows = conn.execute(
            text("SELECT COUNT(*) FROM information_schema.processlist WHERE db = DATABASE() AND id <> CONNECTION_ID()")
        ).scalar_one()
        return rows > 0
    if conn.dialect.name == "postgresql":
        rows = conn.execute(
            text("SELECT COUNT(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()")
        ).scalar_one()
        return rows > 0
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", required=True, help="SQLAlchemy URL of the database")
    parser.add_argument("--yes", action="store_true", help="change the database (default: report only)")
    parser.add_argument("--force", action="store_true", help="go ahead although another session has the database open")
    args = parser.parse_args()

    engine = sa.create_engine(args.url)
    try:
        # Read phase: report what is there. Its transaction is rolled back when the connection closes.
        with engine.connect() as conn:
            dialect = conn.dialect.name
            if dialect not in ("mysql", "mariadb", "sqlite", "postgresql"):
                print(f"Refusing: {dialect} is not supported. Nothing was changed.")
                return 2
            missing = [t for t in REQUIRED_TABLES if t not in _tables(conn)]
            if missing:
                print(
                    f"Refusing: not a PasarGuard database (missing tables: {', '.join(missing)}). Nothing was changed."
                )
                return 2
            revision = _revision(conn)
            footprint = _footprint(conn)
            running = _panel_is_running(conn)

        print(f"current revision : {revision}")
        print(f"target revision  : {PREVIOUS_REVISION}")
        if not footprint["cores"] and not footprint["users_with_credentials"]:
            if revision == PREVIOUS_REVISION:
                print("\nNothing to do: the database is already on the previous revision, with no OpenVPN left.")
                return 0
            if revision != OPENVPN_REVISION:
                print(f"\nNothing to do: revision is {revision!r} and no OpenVPN core exists. Nothing was changed.")
                return 0

        print("\nOpenVPN cores:")
        for core_id, name, tags in footprint["cores"]:
            print(f"  #{core_id} {name!r}  inbounds: {', '.join(tags) or '-'}")
        if footprint["inbounds"]:
            print("\nInbounds to remove:")
            for inbound_id, tag in footprint["inbounds"]:
                print(f"  #{inbound_id} {tag}")
        if footprint["hosts"]:
            print("\nHosts to remove:")
            for host_id, remark in footprint["hosts"]:
                print(f"  #{host_id} {remark}")
        if footprint["emptied_groups"]:
            print("\nGroups left with no inbound, to remove:")
            for group_id, name in footprint["emptied_groups"]:
                print(f"  #{group_id} {name}")
        if footprint["orphaned_users"]:
            print("\nUsers whose only group is removed (kept, without a group):")
            for user_id, username in footprint["orphaned_users"]:
                print(f"  #{user_id} {username}")
        print(f"\nUsers whose OpenVPN credentials will be removed: {len(footprint['users_with_credentials'])}")
        for user_id, username in footprint["users_with_credentials"]:
            print(f"  #{user_id} {username}")

        if not args.yes:
            print("\nReport only. Add --yes to roll back.")
            return 0
        if running and not args.force:
            print("\nRefusing: another session has this database open, so a panel may be running. Stop it first, or")
            print("pass --force if you know nothing else is using the database. Nothing was changed.")
            return 2
        if engine.dialect.name == "sqlite":
            print("\nSQLite lists no sessions, so this script cannot tell whether a panel has the file open.")

        # Write phase: a fresh connection, so the whole rollback is one transaction on a clean session.
        with engine.begin() as conn:
            if _revision(conn) != revision:
                print(f"\nRefusing: the revision changed to {_revision(conn)!r} while reporting. Nothing was changed.")
                return 2
            inbound_ids = [inbound_id for inbound_id, _ in footprint["inbounds"]]
            if inbound_ids:
                conn.execute(
                    text("DELETE FROM hosts WHERE inbound_tag IN :tags").bindparams(
                        sa.bindparam("tags", expanding=True)
                    ),
                    {"tags": [tag for _, tag in footprint["inbounds"]]},
                )
                conn.execute(
                    text("DELETE FROM inbounds_groups_association WHERE inbound_id IN :ids").bindparams(
                        sa.bindparam("ids", expanding=True)
                    ),
                    {"ids": inbound_ids},
                )
                conn.execute(
                    text("DELETE FROM inbounds WHERE id IN :ids").bindparams(sa.bindparam("ids", expanding=True)),
                    {"ids": inbound_ids},
                )
            core_ids = [core_id for core_id, _, _ in footprint["cores"]]
            if core_ids:
                conn.execute(
                    text("UPDATE nodes SET core_config_id = NULL WHERE core_config_id IN :ids").bindparams(
                        sa.bindparam("ids", expanding=True)
                    ),
                    {"ids": core_ids},
                )
            emptied_group_ids = [group_id for group_id, _ in footprint["emptied_groups"]]
            if emptied_group_ids:
                conn.execute(
                    text("DELETE FROM users_groups_association WHERE groups_id IN :ids").bindparams(
                        sa.bindparam("ids", expanding=True)
                    ),
                    {"ids": emptied_group_ids},
                )
                conn.execute(
                    text("DELETE FROM inbounds_groups_association WHERE group_id IN :ids").bindparams(
                        sa.bindparam("ids", expanding=True)
                    ),
                    {"ids": emptied_group_ids},
                )
                if "template_group_association" in _tables(conn):
                    conn.execute(
                        text("DELETE FROM template_group_association WHERE group_id IN :ids").bindparams(
                            sa.bindparam("ids", expanding=True)
                        ),
                        {"ids": emptied_group_ids},
                    )
                conn.execute(
                    text(f"DELETE FROM {_q(conn, 'groups')} WHERE id IN :ids").bindparams(
                        sa.bindparam("ids", expanding=True)
                    ),
                    {"ids": emptied_group_ids},
                )
            conn.execute(text("DELETE FROM core_configs WHERE type = 'openvpn'"))
            changed_users = 0
            update_settings = _set_json(conn, "users", "proxy_settings")
            for user_id, raw in conn.execute(
                text("SELECT id, proxy_settings FROM users WHERE " + _json_has_credentials(conn))
            ).all():
                settings = _as_obj(raw)
                settings.pop("openvpn", None)
                conn.execute(text(update_settings), {"p": json.dumps(settings), "id": user_id})
                changed_users += 1
            conn.execute(text("UPDATE alembic_version SET version_num = :rev"), {"rev": PREVIOUS_REVISION})

        # Verify on a third, fresh connection: DDL is not transactional on MySQL, so read what is really there.
        with engine.connect() as conn:
            left = _footprint(conn)
            revision_after = _revision(conn)
        print()
        if (
            left["cores"]
            or left["inbounds"]
            or left["hosts"]
            or left["users_with_credentials"]
            or left["emptied_groups"]
        ):
            print("INCOMPLETE: OpenVPN rows are still there. Do NOT start the previous image on this database.")
            return 1
        if revision_after != PREVIOUS_REVISION:
            print(f"INCOMPLETE: revision is {revision_after}. Do NOT start the previous image on this database.")
            return 1
        print(
            f"Removed {len(footprint['cores'])} core(s), {len(footprint['inbounds'])} inbound(s), "
            f"{len(footprint['hosts'])} host(s), {len(footprint['emptied_groups'])} group(s); "
            f"cleared the OpenVPN settings of {changed_users} user(s); stamped revision {PREVIOUS_REVISION}."
        )
        print("Start the previous image: it accepts this database as it is.")
        return 0
    finally:
        engine.dispose()


if __name__ == "__main__":
    sys.exit(main())
