"""Users and API keys."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import ApiKey, User


class UserRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.s = session

    async def get(self, username: str) -> User | None:
        return await self.s.scalar(select(User).where(User.username == username))

    async def all(self) -> list[User]:
        return list(await self.s.scalars(select(User).order_by(User.username)))

    async def create(
        self, *, username: str, password_hash: str, roles: list[str], display_name: str = ""
    ) -> User:
        user = User(
            username=username,
            password_hash=password_hash,
            roles=roles,
            display_name=display_name,
            is_active=True,
            token_version=1,
        )
        self.s.add(user)
        await self.s.flush()
        return user


class ApiKeyRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.s = session

    async def get_by_hash(self, key_hash: str) -> ApiKey | None:
        return await self.s.scalar(select(ApiKey).where(ApiKey.key_hash == key_hash))

    async def get(self, name: str) -> ApiKey | None:
        return await self.s.scalar(select(ApiKey).where(ApiKey.name == name))

    async def all(self) -> list[ApiKey]:
        return list(await self.s.scalars(select(ApiKey).order_by(ApiKey.name)))

    async def create(
        self,
        *,
        name: str,
        prefix: str,
        key_hash: str,
        roles: list[str],
        created_by: str,
        expires_at: datetime | None,
    ) -> ApiKey:
        key = ApiKey(
            name=name,
            prefix=prefix,
            key_hash=key_hash,
            roles=roles,
            created_by=created_by,
            expires_at=expires_at,
        )
        self.s.add(key)
        await self.s.flush()
        return key
