"""Authenticated identities. Phase 4 builds these from JWTs; tests construct them directly."""

from __future__ import annotations

from dataclasses import dataclass

from app.core.enums import ActorType, Role

APPROVER_ROLES = frozenset({Role.APPROVER, Role.ADMIN})
RESPONDER_ROLES = frozenset({Role.RESPONDER, Role.APPROVER, Role.ADMIN})


@dataclass(frozen=True)
class Principal:
    subject: str  # e.g. "alice"
    kind: ActorType
    roles: frozenset[Role]

    @property
    def actor_id(self) -> str:
        return f"{self.kind.value}:{self.subject}"

    @property
    def is_human(self) -> bool:
        return self.kind is ActorType.USER

    def highest_role(self, allowed: frozenset[Role]) -> Role | None:
        for role in (Role.ADMIN, Role.APPROVER, Role.RESPONDER, Role.VIEWER):
            if role in allowed and role in self.roles:
                return role
        return None
