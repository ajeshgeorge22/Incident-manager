"""Text embeddings for runbook and incident retrieval (pgvector, 384 dimensions).

``HashingEmbedder`` is a deterministic, offline *lexical* embedder: signed feature hashing of
word unigrams and bigrams, L2-normalised. It needs no model download and no API, so retrieval
works in tests and air-gapped demos. It matches on shared vocabulary, not meaning; a semantic
embedding model can replace it behind the same ``Embedder`` protocol (stored vectors must then
be re-computed).
"""

from __future__ import annotations

import hashlib
import itertools
import math
import re
from typing import Protocol

from app.models.knowledge import EMBEDDING_DIM

_TOKEN = re.compile(r"[a-z][a-z0-9_]+")
_STOP = frozenset(
    "the a an and or of to in on for with is are was were be by at from as it this that into "
    "not no if then than when while after before during per via".split()
)


class Embedder(Protocol):
    dim: int

    def embed(self, text: str) -> list[float]: ...


class HashingEmbedder:
    dim = EMBEDDING_DIM

    def embed(self, text: str) -> list[float]:
        tokens = [t for t in _TOKEN.findall(text.lower()) if t not in _STOP]
        features = tokens + [f"{a}_{b}" for a, b in itertools.pairwise(tokens)]
        vec = [0.0] * self.dim
        for feature in features:
            digest = hashlib.blake2b(feature.encode(), digest_size=8).digest()
            index = int.from_bytes(digest[:4], "little") % self.dim
            vec[index] += 1.0 if digest[4] & 1 else -1.0
        norm = math.sqrt(sum(v * v for v in vec))
        return [v / norm for v in vec] if norm else vec
