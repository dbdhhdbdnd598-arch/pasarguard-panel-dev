"""drop openvpn_endpoints from hosts, add openvpn_overrides

Revision ID: df7a2e714abb
Revises: a4f1c8d2e6b0
Create Date: 2026-12-20 16:40:00.000000

An OpenVPN host is one inbound, so one transport and one port; what it may have several of is addresses,
which it always had. The separate endpoint list (address, port and transport of its own) is removed, and in
its place the host may hold the client's own settings (``openvpn_overrides``), every one of them optional.
"""

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "df7a2e714abb"
down_revision = "a4f1c8d2e6b0"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Whatever an admin saved as endpoints is dropped with the column: the release that introduced it
    # lived for hours on one panel, and its hosts keep their address and port.
    op.drop_column("hosts", "openvpn_endpoints")
    # Nullable and without a default: every existing host reads as "no overrides".
    op.add_column("hosts", sa.Column("openvpn_overrides", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("hosts", "openvpn_overrides")
    op.add_column("hosts", sa.Column("openvpn_endpoints", sa.JSON(), nullable=True))
