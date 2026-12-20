"""add openvpn core type

Revision ID: 7c1e4a9b3d02
Revises: 24b15fc6d09a
Create Date: 2026-12-19 20:00:00.000000

"""

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "7c1e4a9b3d02"
down_revision = "24b15fc6d09a"
branch_labels = None
depends_on = None


# The value list the column had before this revision, in the order the model declared them.
CORE_TYPES_BEFORE = ("xray", "wg", "mtproto", "singbox")
CORE_TYPES_AFTER = (*CORE_TYPES_BEFORE, "openvpn")


def upgrade() -> None:
    dialect = op.get_bind().dialect.name

    if dialect == "postgresql":
        # Appended at the end, so every stored label keeps its meaning. Not used in this transaction,
        # which is what lets PostgreSQL run it inside the migration's own transaction.
        op.execute("ALTER TYPE coretype ADD VALUE IF NOT EXISTS 'openvpn'")
    elif dialect in ("mysql", "mariadb"):
        # A native ENUM: the value list must be widened before any row can store the new type.
        # Appending at the end lets the server change the definition without rebuilding the table.
        op.alter_column(
            "core_configs",
            "type",
            existing_type=sa.Enum(*CORE_TYPES_BEFORE, name="coretype"),
            type_=sa.Enum(*CORE_TYPES_AFTER, name="coretype"),
            existing_nullable=False,
            existing_server_default="xray",
        )
    # SQLite keeps the enum as text with no value list: nothing to change.


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name

    if dialect == "postgresql":
        # PostgreSQL cannot drop an enum value, and rebuilding the type would rewrite the column.
        # The extra label is harmless to the previous version, which never writes it.
        return

    try:
        result = bind.execute(sa.text("SELECT COUNT(*) FROM core_configs WHERE type = 'openvpn'"))
    except sa.exc.DatabaseError as exc:
        # Walking back below 6d0f9e5f2b87 reaches a database that has no core_configs yet, so nothing
        # can hold an OpenVPN core. Engines differ on the class: PostgreSQL and MySQL raise a
        # ProgrammingError, SQLite an OperationalError. The table name in the message is the test.
        if "core_configs" not in str(getattr(exc, "orig", "")):
            raise
        return
    if result is None:
        # Alembic's offline (--sql) bind records statements but returns no rows, so the guard cannot run.
        raise RuntimeError(
            "this revision cannot be rendered as an offline script; run `alembic downgrade` against the database"
        )
    remaining = result.scalar()
    if remaining:
        raise RuntimeError(f"{remaining} OpenVPN core(s) still exist; delete them before downgrading this revision")

    if dialect in ("mysql", "mariadb"):
        op.alter_column(
            "core_configs",
            "type",
            existing_type=sa.Enum(*CORE_TYPES_AFTER, name="coretype"),
            type_=sa.Enum(*CORE_TYPES_BEFORE, name="coretype"),
            existing_nullable=False,
            existing_server_default="xray",
        )
