"""Human users and machine API keys.

Database-level guarantees behind authorization:

* a user can never hold the ``ingest`` role (that role is for machines only);
* an API key can never hold ``approver`` or ``admin``, so no machine credential can approve a
  recovery plan, even if application code were wrong;
* API keys are stored only as SHA-256 hashes; the plaintext is shown once, at creation.
"""

from __future__ import annotations

from datetime import datetime

import sqlalchemy as sa
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class User(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "users"
    __table_args__ = (
        sa.CheckConstraint("NOT ('ingest' = ANY(roles))", name="cannot_ingest"),
        sa.CheckConstraint(
            "roles <@ ARRAY['viewer','responder','approver','admin']::text[]", name="known_roles"
        ),
        sa.CheckConstraint("cardinality(roles) >= 1", name="has_role"),
    )

    username: Mapped[str] = mapped_column(sa.String(64), unique=True)
    display_name: Mapped[str] = mapped_column(sa.String(200), default="")
    password_hash: Mapped[str] = mapped_column(sa.String(255))
    roles: Mapped[list[str]] = mapped_column(sa.ARRAY(sa.Text))
    is_active: Mapped[bool] = mapped_column(sa.Boolean, default=True)
    last_login_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    # Bumped on password change or deactivation: tokens issued before it stop working.
    token_version: Mapped[int] = mapped_column(sa.Integer, default=1)


class ApiKey(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "api_keys"
    __table_args__ = (
        sa.CheckConstraint(
            "roles <@ ARRAY['viewer','responder','ingest']::text[]", name="no_privileged_roles"
        ),
        sa.CheckConstraint("cardinality(roles) >= 1", name="has_role"),
    )

    name: Mapped[str] = mapped_column(sa.String(64), unique=True)
    # First characters of the key, safe to display so operators can tell keys apart.
    prefix: Mapped[str] = mapped_column(sa.String(16))
    key_hash: Mapped[str] = mapped_column(sa.String(64), unique=True)
    roles: Mapped[list[str]] = mapped_column(sa.ARRAY(sa.Text))
    created_by: Mapped[str] = mapped_column(sa.String(200))
    expires_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))


__all__ = ["ApiKey", "User"]
