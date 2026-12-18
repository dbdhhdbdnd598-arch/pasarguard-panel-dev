"""legacy branch: volume baskets tables (already created by the build that owned them)

Revision ID: pengu_0002
Revises: pengu_0001
Create Date: 2026-11-24 00:00:00.000000

"""

# revision identifiers, used by Alembic.
revision = "pengu_0002"
down_revision = "pengu_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # No-op on purpose: the tables exist only on databases created by the legacy build and
    # are left exactly as they are. Nothing in this code base reads or writes them.
    pass


def downgrade() -> None:
    pass
