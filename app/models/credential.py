from __future__ import annotations

from sqlalchemy import String, Integer, ForeignKey, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.types import UUID_TYPE, TZ_DATETIME


class Credential(Base):
    __tablename__ = "credentials"

    user_id: Mapped = mapped_column(UUID_TYPE, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    password_changed_at: Mapped = mapped_column(TZ_DATETIME, server_default=func.now(), nullable=False)
    # The two lockout columns are no longer used: wrong passwords are counted in Redis (AuthService.login).
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    lockout_until: Mapped = mapped_column(TZ_DATETIME, nullable=True)
    last_login_at: Mapped = mapped_column(TZ_DATETIME, nullable=True)

    user = relationship("User", back_populates="credential")
