"""legacy branch: nullable volume on basket rows (already applied by the build that owned it)

Revision ID: pengu_0003
Revises: pengu_0002
Create Date: 2026-11-30 00:00:00.000000

"""

# revision identifiers, used by Alembic.
revision = "pengu_0003"
down_revision = "pengu_0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # No-op on purpose, like the two legacy revisions before it.
    pass


def downgrade() -> None:
    pass
