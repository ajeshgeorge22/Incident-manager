"""Service catalog, including the per-service limits remediation must stay within."""

from __future__ import annotations

from typing import Any

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.enums import Environment
from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin, str_enum


class Service(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "services"
    __table_args__ = (
        sa.UniqueConstraint("name", "environment"),
        sa.CheckConstraint("tier BETWEEN 1 AND 3", name="tier_range"),
        sa.CheckConstraint(
            "min_replicas >= 1 AND max_replicas >= min_replicas", name="replica_bounds"
        ),
    )

    name: Mapped[str] = mapped_column(sa.String(100))
    environment: Mapped[Environment] = mapped_column(str_enum(Environment, "environment"))
    tier: Mapped[int] = mapped_column(sa.SmallInteger, default=2)
    owner_team: Mapped[str] = mapped_column(sa.String(100))
    description: Mapped[str] = mapped_column(sa.Text, default="")
    min_replicas: Mapped[int] = mapped_column(sa.SmallInteger, default=1)
    max_replicas: Mapped[int] = mapped_column(sa.SmallInteger, default=4)
    # Services this one depends on (e.g. its database). Investigation also queries their telemetry.
    dependencies: Mapped[list[str]] = mapped_column(
        sa.ARRAY(sa.String(100)), default=list, server_default="{}"
    )
    # Config keys an APPLY_CONFIG_CHANGE action may touch, with bounds, e.g.
    # {"DB_POOL_MAX_SIZE": {"type": "int", "min": 5, "max": 100}}
    allowed_config: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
