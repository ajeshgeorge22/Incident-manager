"""LLM-written postmortem narrative on top of a rule-built, fact-checked skeleton.

Facts stay deterministic: timeline, timestamps, TTD/TTA/TTR, root-cause status, evidence,
actions and verification. The LLM rewrites only the narrative fields (executive summary,
contributing factors, what went well/poorly, improvements, lessons). Its text is rejected if it
introduces any number, time or version absent from the facts, or overstates the root-cause status.
"""

from __future__ import annotations

import json
import re

from pydantic import BaseModel, Field

from app.agents.reasoning.common import GroundingError, LLMCallRecord, consult
from app.core.enums import HypothesisStatus
from app.llm.base import LLMProvider, LLMRequest
from app.llm.safety import invented_numbers
from app.schemas.postmortem import Postmortem

AGENT = "postmortem"

NARRATIVE_FIELDS = (
    "executive_summary",
    "contributing_factors",
    "went_well",
    "went_poorly",
    "detection_response_improvements",
    "lessons_learned",
)


class PostmortemNarrative(BaseModel):
    executive_summary: str = Field(max_length=3000)
    contributing_factors: list[str] = Field(max_length=10)
    went_well: list[str] = Field(max_length=10)
    went_poorly: list[str] = Field(max_length=10)
    detection_response_improvements: list[str] = Field(max_length=10)
    lessons_learned: list[str] = Field(max_length=10)


SYSTEM = """You are the postmortem agent of SentinelAI. Write the narrative parts of a blameless
SRE postmortem from the facts provided.

Rules:
- Use only the facts given. Do not invent customer impact, timestamps, durations, counts,
  versions or names. If something is unknown, say it is unknown.
- Keep the stated root-cause status. If it is not CONFIRMED, describe the cause as probable or
  unverified, never as confirmed.
- Blameless: describe systems and processes, not individuals.
- Be concise and specific; each list item is one sentence."""

_OVERCLAIM = re.compile(r"(?i)(?<!not )(?<!un)\bconfirmed\b")


class PostmortemWriter:
    name = AGENT

    def __init__(self, llm: LLMProvider) -> None:
        self._llm = llm

    async def run(self, skeleton: Postmortem) -> tuple[Postmortem, LLMCallRecord]:
        facts = skeleton.model_dump(mode="json", exclude=set(NARRATIVE_FIELDS))
        facts_json = json.dumps(facts, indent=1).replace("<", "\\u003c")
        draft = PostmortemNarrative(**{f: getattr(skeleton, f) for f in NARRATIVE_FIELDS})
        reference = facts_json + json.dumps(draft.model_dump())
        draft_json = json.dumps(draft.model_dump(), indent=1).replace("<", "\\u003c")
        user = (
            f"<facts>\n{facts_json}\n</facts>\n\n"
            f"<current_draft>\n{draft_json}\n</current_draft>\n\n"
            "Rewrite the narrative fields for an engineering audience."
        )

        def accept(n: PostmortemNarrative) -> Postmortem:
            text = " ".join(
                [
                    n.executive_summary,
                    *n.contributing_factors,
                    *n.went_well,
                    *n.went_poorly,
                    *n.detection_response_improvements,
                    *n.lessons_learned,
                ]
            )
            invented = invented_numbers(text, reference)
            if invented:
                raise GroundingError(
                    f"narrative introduces figures not in the facts: {sorted(invented)}"
                )
            if skeleton.root_cause_status is not HypothesisStatus.CONFIRMED and _OVERCLAIM.search(
                text
            ):
                raise GroundingError("narrative calls an unconfirmed root cause confirmed")
            return Postmortem.model_validate({**skeleton.model_dump(), **n.model_dump()})

        result, record = await consult(
            self._llm,
            LLMRequest(
                agent=AGENT, system=SYSTEM, user=user, schema=PostmortemNarrative, draft=draft
            ),
            accept,
        )
        return (result or skeleton), record
