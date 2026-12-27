from __future__ import annotations

import uuid
from sqlalchemy import String, ForeignKey, func, Index
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.types import UUID_TYPE, TZ_DATETIME


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    id: Mapped[uuid.UUID] = mapped_column(UUID_TYPE, primary_key=True, default=uuid.uuid4)
    user_id: Mapped = mapped_column(UUID_TYPE, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped = mapped_column(TZ_DATETIME, server_default=func.now(), nullable=False)
    expires_at: Mapped = mapped_column(TZ_DATETIME, nullable=False)
    revoked_at: Mapped = mapped_column(TZ_DATETIME, nullable=True)
    last_used_at: Mapped = mapped_column(TZ_DATETIME, nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Set only on an app's token: which app, and the one address its access tokens are good for. Unset = the portal.
    client_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resource: Mapped[str | None] = mapped_column(String(255), nullable=True)
    rotated_at: Mapped = mapped_column(TZ_DATETIME, nullable=True)  # when an app swapped it for the next one

    user = relationship("User", back_populates="refresh_tokens")

    __table_args__ = (
        Index("ix_refresh_tokens_user_id", "user_id"),
        Index("ix_refresh_tokens_expires_at", "expires_at"),
    )
