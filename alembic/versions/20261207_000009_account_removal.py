"""Generic durable operator account removal journal."""
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql as pg
from alembic import op

revision = "20261207_000009"
down_revision = "20261113_000008"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "account_removal_operations",
        sa.Column("id", pg.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("product", sa.String(64), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("preview_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("user_id", pg.UUID(as_uuid=True), nullable=True),
        sa.Column("org_id", pg.UUID(as_uuid=True), nullable=True),
        sa.Column("email", sa.String(320), nullable=True),
        sa.Column("normalized_email", sa.String(320), nullable=True),
        sa.Column("stripe_customer_id", sa.String(64), nullable=True),
        sa.Column("entra_tenant_id", pg.UUID(as_uuid=True), nullable=True),
        sa.Column("scope_snapshot", pg.JSONB(), nullable=True),
        sa.Column("entra_objects", pg.JSONB(), nullable=True),
        sa.Column("prepare_state", sa.String(8), nullable=False),
        sa.Column("prepare_outcome", sa.String(40), nullable=True),
        sa.Column("prepare_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("prepare_finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("uam_delete_state", sa.String(8), nullable=False),
        sa.Column("uam_delete_outcome", sa.String(40), nullable=True),
        sa.Column("uam_delete_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("uam_delete_finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("entra_delete_state", sa.String(8), nullable=False),
        sa.Column("entra_delete_outcome", sa.String(40), nullable=True),
        sa.Column("entra_delete_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("entra_delete_finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("core_erase_state", sa.String(8), nullable=False),
        sa.Column("core_erase_outcome", sa.String(40), nullable=True),
        sa.Column("core_erase_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("core_erase_finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("state in ('preview','running','complete')", name="ck_removal_state"),
        sa.CheckConstraint("prepare_state in ('pending','failed','done')", name="ck_removal_prepare_state"),
        sa.CheckConstraint("prepare_outcome is null or prepare_outcome in ('deactivated_tokens_revoked','storage_unavailable','target_changed','stripe_unavailable','graph_unconfigured','graph_timeout','graph_unauthorized','graph_forbidden','graph_unavailable','graph_invalid_response','core_unavailable','core_verification_failed')", name="ck_removal_prepare_outcome"),
        sa.CheckConstraint("uam_delete_state in ('pending','failed','done')", name="ck_removal_uam_delete_state"),
        sa.CheckConstraint("uam_delete_outcome is null or uam_delete_outcome in ('deleted_verified','storage_unavailable','target_changed','stripe_unavailable','graph_unconfigured','graph_timeout','graph_unauthorized','graph_forbidden','graph_unavailable','graph_invalid_response','core_unavailable','core_verification_failed')", name="ck_removal_uam_delete_outcome"),
        sa.CheckConstraint("entra_delete_state in ('pending','failed','done')", name="ck_removal_entra_delete_state"),
        sa.CheckConstraint("entra_delete_outcome is null or entra_delete_outcome in ('confirmed_absent','storage_unavailable','target_changed','stripe_unavailable','graph_unconfigured','graph_timeout','graph_unauthorized','graph_forbidden','graph_unavailable','graph_invalid_response','core_unavailable','core_verification_failed')", name="ck_removal_entra_delete_outcome"),
        sa.CheckConstraint("core_erase_state in ('pending','failed','done')", name="ck_removal_core_erase_state"),
        sa.CheckConstraint("core_erase_outcome is null or core_erase_outcome in ('erased_verified','storage_unavailable','target_changed','stripe_unavailable','graph_unconfigured','graph_timeout','graph_unauthorized','graph_forbidden','graph_unavailable','graph_invalid_response','core_unavailable','core_verification_failed')", name="ck_removal_core_erase_outcome"),
        sa.CheckConstraint("(state = 'complete' and completed_at is not null and prepare_state = 'done' and uam_delete_state = 'done' and entra_delete_state = 'done' and core_erase_state = 'done' and user_id is null and org_id is null and email is null and normalized_email is null and stripe_customer_id is null and entra_tenant_id is null and scope_snapshot is null and entra_objects is null) or (state in ('preview','running') and completed_at is null and user_id is not null and org_id is not null and email is not null and normalized_email is not null and entra_tenant_id is not null and scope_snapshot is not null and entra_objects is not null)", name="ck_removal_receipt"),
    )
    op.create_index("uq_removal_unfinished_user", "account_removal_operations", ["user_id"],
                    unique=True, postgresql_where=sa.text("state in ('preview','running')"))


def downgrade():
    op.drop_index("uq_removal_unfinished_user", table_name="account_removal_operations")
    op.drop_table("account_removal_operations")
