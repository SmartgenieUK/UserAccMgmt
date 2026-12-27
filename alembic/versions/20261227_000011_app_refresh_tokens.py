from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.db.types import TZ_DATETIME

revision = "20261227_000011"
down_revision = "20261218_000010"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("refresh_tokens", sa.Column("client_id", sa.String(64), nullable=True))
    op.add_column("refresh_tokens", sa.Column("resource", sa.String(255), nullable=True))
    op.add_column("refresh_tokens", sa.Column("rotated_at", TZ_DATETIME, nullable=True))


def downgrade():
    # Without these columns an app's token cannot be told from a portal one. (It is of no use as one either way.)
    op.execute("DELETE FROM refresh_tokens WHERE client_id IS NOT NULL")
    op.drop_column("refresh_tokens", "rotated_at")
    op.drop_column("refresh_tokens", "resource")
    op.drop_column("refresh_tokens", "client_id")
