"""Knowledge base: runbooks (``knowledge/runbooks/*.md``) and past postmortems, searched by vector.

Runbooks are operational guidance. Past postmortems become ``incident:pm:<id>`` historical matches
for later incidents, so the platform learns from what it has already resolved.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import yaml
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agents.log_analysis import message_template
from app.core.enums import IncidentCategory
from app.knowledge.embeddings import Embedder
from app.repositories.knowledge import KnowledgeRepository
from app.schemas.evidence import HistoricalIncidentMatch, RunbookReference
from app.schemas.postmortem import Postmortem

RUNBOOK_DIR = Path(__file__).resolve().parents[2] / "knowledge" / "runbooks"


@dataclass(frozen=True)
class RunbookDoc:
    slug: str
    title: str
    category: str
    service: str | None
    tags: list[str]
    body: str


def load_runbooks(directory: Path = RUNBOOK_DIR) -> list[RunbookDoc]:
    docs = []
    for path in sorted(directory.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        _, front, body = text.split("---", 2)
        meta = yaml.safe_load(front)
        docs.append(
            RunbookDoc(
                slug=str(meta["slug"]),
                title=str(meta["title"]),
                category=str(meta["category"]),
                service=meta.get("service"),
                tags=[str(t) for t in meta.get("tags", [])],
                body=body.strip(),
            )
        )
    return docs


def symptom_signature(title: str, category: str, problem_messages: Iterable[str]) -> str:
    """What an incident looked like: the text both indexing and search embed.

    Using the same representation on both sides makes a recurrence of a known failure score high,
    even though the stored postmortem also describes its cause and fix.
    """
    templates = list(dict.fromkeys(message_template(m) for m in problem_messages))
    return " ".join([title, category, *templates])[:4000]


class KnowledgeBase:
    def __init__(
        self, session_factory: async_sessionmaker[AsyncSession], embedder: Embedder
    ) -> None:
        self._sessions = session_factory
        self._embedder = embedder

    async def seed_runbooks(self, directory: Path = RUNBOOK_DIR) -> int:
        docs = load_runbooks(directory)
        async with self._sessions() as session, session.begin():
            repo = KnowledgeRepository(session)
            for doc in docs:
                await repo.upsert_runbook(
                    slug=doc.slug,
                    title=doc.title,
                    service=doc.service,
                    category=doc.category,
                    body=doc.body,
                    tags=doc.tags,
                    embedding=self._embedder.embed(f"{doc.title} {' '.join(doc.tags)} {doc.body}"),
                )
        return len(docs)

    async def runbooks(
        self, query: str, *, service: str | None, limit: int = 3
    ) -> list[RunbookReference]:
        async with self._sessions() as session:
            hits = await KnowledgeRepository(session).search_runbooks(
                self._embedder.embed(query), service=service, limit=limit
            )
        return [
            RunbookReference(
                evidence_id=f"runbook:{rb.slug}",
                slug=rb.slug,
                title=rb.title,
                category=rb.category,
                excerpt=rb.body[:2000],
                similarity=max(0.0, min(1.0, score)),
            )
            for rb, score in hits
            if score > 0.05
        ]

    async def similar_incidents(
        self, query: str, *, exclude: uuid.UUID | None, limit: int = 3
    ) -> list[HistoricalIncidentMatch]:
        async with self._sessions() as session:
            hits = await KnowledgeRepository(session).search_postmortems(
                self._embedder.embed(query), exclude=exclude, limit=limit
            )
        matches = []
        for pm, incident, score in hits:
            content = Postmortem.model_validate(pm.content)
            matches.append(
                HistoricalIncidentMatch(
                    evidence_id=f"incident:pm:{incident.id}",
                    incident_ref=str(incident.id),
                    title=content.title,
                    category=IncidentCategory(incident.category),
                    root_cause=content.technical_root_cause[:2000],
                    resolution="; ".join(content.recovery_actions_performed)[:2000]
                    or content.recovery_verification,
                    similarity=max(0.0, min(1.0, score)),
                )
            )
        return matches

    async def index_postmortem(
        self, incident_id: uuid.UUID, pm: Postmortem, signature: str
    ) -> None:
        async with self._sessions() as session, session.begin():
            await KnowledgeRepository(session).set_postmortem_embedding(
                incident_id, self._embedder.embed(f"{signature} {pm.technical_root_cause}")
            )
