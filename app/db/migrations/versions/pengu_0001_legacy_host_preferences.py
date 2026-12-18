"""legacy branch: per-admin host preferences column (already applied by the build that created it)

Revision ID: pengu_0001
Revises: 1a2b3c4d5e6f
Create Date: 2026-11-08 00:00:00.000000

"""

# revision identifiers, used by Alembic.
revision = "pengu_0001"
down_revision = "1a2b3c4d5e6f"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # No-op on purpose: databases carrying this revision already have the column, and it is
    # created by 371e11d28367 for every other database.
    pass


def downgrade() -> None:
    pass
