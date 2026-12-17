"""add per-admin host preferences

Revision ID: 371e11d28367
Revises: 47b25ecf931d
Create Date: 2026-12-17 00:00:00.000000

"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision = "371e11d28367"
down_revision = "47b25ecf931d"
branch_labels = None
depends_on = None


def upgrade() -> None:
    json_type = sa.JSON().with_variant(postgresql.JSONB(none_as_null=True), "postgresql")
    with op.batch_alter_table("admins") as batch_op:
        batch_op.add_column(sa.Column("host_preferences", json_type, nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("admins") as batch_op:
        batch_op.drop_column("host_preferences")
