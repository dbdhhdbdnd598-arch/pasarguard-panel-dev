"""add openvpn_endpoints json to hosts

Revision ID: a4f1c8d2e6b0
Revises: 7c1e4a9b3d02
Create Date: 2026-12-20 15:00:00.000000

"""

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "a4f1c8d2e6b0"
down_revision = "7c1e4a9b3d02"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Nullable and without a default: every existing host reads as "no endpoints", and the panel before this
    # release ignores the column.
    op.add_column("hosts", sa.Column("openvpn_endpoints", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("hosts", "openvpn_endpoints")
