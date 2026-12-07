from __future__ import annotations

import uuid
from sqlalchemy import String, CheckConstraint, Index, text, JSON
from sqlalchemy.orm import mapped_column
from app.db.base import Base
from app.db.types import UUID_TYPE, TZ_DATETIME, JSONB_TYPE


# Selector scrubbing must produce SQL null, including on the SQLite fixture.
SELECTOR_JSON = type(JSONB_TYPE)(none_as_null=True).with_variant(JSON(none_as_null=True), "sqlite")


class AccountRemovalOperation(Base):
    """Durable recovery selectors; completion leaves only a non-personal receipt."""
    __tablename__ = "account_removal_operations"

    id = mapped_column(UUID_TYPE, primary_key=True, default=uuid.uuid4)
    product = mapped_column(String(64), nullable=False)
    state = mapped_column(String(16), nullable=False, default="preview")
    created_at = mapped_column(TZ_DATETIME, nullable=False)
    updated_at = mapped_column(TZ_DATETIME, nullable=False)
    preview_expires_at = mapped_column(TZ_DATETIME, nullable=False)
    completed_at = mapped_column(TZ_DATETIME, nullable=True)
    user_id = mapped_column(UUID_TYPE, nullable=True)
    org_id = mapped_column(UUID_TYPE, nullable=True)
    email = mapped_column(String(320), nullable=True)
    normalized_email = mapped_column(String(320), nullable=True)
    stripe_customer_id = mapped_column(String(64), nullable=True)
    entra_tenant_id = mapped_column(UUID_TYPE, nullable=True)
    scope_snapshot = mapped_column(SELECTOR_JSON, nullable=True)
    entra_objects = mapped_column(SELECTOR_JSON, nullable=True)
    prepare_state = mapped_column(String(8), nullable=False, default="pending")
    prepare_outcome = mapped_column(String(40), nullable=True)
    prepare_started_at = mapped_column(TZ_DATETIME, nullable=True)
    prepare_finished_at = mapped_column(TZ_DATETIME, nullable=True)
    uam_delete_state = mapped_column(String(8), nullable=False, default="pending")
    uam_delete_outcome = mapped_column(String(40), nullable=True)
    uam_delete_started_at = mapped_column(TZ_DATETIME, nullable=True)
    uam_delete_finished_at = mapped_column(TZ_DATETIME, nullable=True)
    entra_delete_state = mapped_column(String(8), nullable=False, default="pending")
    entra_delete_outcome = mapped_column(String(40), nullable=True)
    entra_delete_started_at = mapped_column(TZ_DATETIME, nullable=True)
    entra_delete_finished_at = mapped_column(TZ_DATETIME, nullable=True)
    core_erase_state = mapped_column(String(8), nullable=False, default="pending")
    core_erase_outcome = mapped_column(String(40), nullable=True)
    core_erase_started_at = mapped_column(TZ_DATETIME, nullable=True)
    core_erase_finished_at = mapped_column(TZ_DATETIME, nullable=True)

    __table_args__ = (
        CheckConstraint("state in ('preview','running','complete')", name="ck_removal_state"),
        CheckConstraint("prepare_state in ('pending','failed','done')", name="ck_removal_prepare_state"),
        CheckConstraint("prepare_outcome is null or prepare_outcome in ('deactivated_tokens_revoked','storage_unavailable','target_changed','stripe_unavailable','graph_unconfigured','graph_timeout','graph_unauthorized','graph_forbidden','graph_unavailable','graph_invalid_response','core_unavailable','core_verification_failed')", name="ck_removal_prepare_outcome"),
        CheckConstraint("uam_delete_state in ('pending','failed','done')", name="ck_removal_uam_delete_state"),
        CheckConstraint("uam_delete_outcome is null or uam_delete_outcome in ('deleted_verified','storage_unavailable','target_changed','stripe_unavailable','graph_unconfigured','graph_timeout','graph_unauthorized','graph_forbidden','graph_unavailable','graph_invalid_response','core_unavailable','core_verification_failed')", name="ck_removal_uam_delete_outcome"),
        CheckConstraint("entra_delete_state in ('pending','failed','done')", name="ck_removal_entra_delete_state"),
        CheckConstraint("entra_delete_outcome is null or entra_delete_outcome in ('confirmed_absent','storage_unavailable','target_changed','stripe_unavailable','graph_unconfigured','graph_timeout','graph_unauthorized','graph_forbidden','graph_unavailable','graph_invalid_response','core_unavailable','core_verification_failed')", name="ck_removal_entra_delete_outcome"),
        CheckConstraint("core_erase_state in ('pending','failed','done')", name="ck_removal_core_erase_state"),
        CheckConstraint("core_erase_outcome is null or core_erase_outcome in ('erased_verified','storage_unavailable','target_changed','stripe_unavailable','graph_unconfigured','graph_timeout','graph_unauthorized','graph_forbidden','graph_unavailable','graph_invalid_response','core_unavailable','core_verification_failed')", name="ck_removal_core_erase_outcome"),
        CheckConstraint("(state = 'complete' and completed_at is not null and prepare_state = 'done' and uam_delete_state = 'done' and entra_delete_state = 'done' and core_erase_state = 'done' and user_id is null and org_id is null and email is null and normalized_email is null and stripe_customer_id is null and entra_tenant_id is null and scope_snapshot is null and entra_objects is null) or (state in ('preview','running') and completed_at is null and user_id is not null and org_id is not null and email is not null and normalized_email is not null and entra_tenant_id is not null and scope_snapshot is not null and entra_objects is not null)", name="ck_removal_receipt"),
        Index("uq_removal_unfinished_user", "user_id", unique=True,
              postgresql_where=text("state in ('preview','running')"),
              sqlite_where=text("state in ('preview','running')")),
    )
