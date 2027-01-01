"""merge upstream v6.0.0 into the OpenVPN branch

Revision ID: b51334600a68
Revises: ab41d18ef722, df7a2e714abb
Create Date: 2027-01-01 00:00:00.000000

Both branches grow out of 47b25ecf931d: upstream's adds the next-plan and reminder indexes and the
node enrollment table (ab41d18ef722), ours adds OpenVPN (df7a2e714abb). Neither touches what the other
created, so the merge changes nothing.
"""

# revision identifiers, used by Alembic.
revision = "b51334600a68"
down_revision = ("ab41d18ef722", "df7a2e714abb")
branch_labels = None
depends_on = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
