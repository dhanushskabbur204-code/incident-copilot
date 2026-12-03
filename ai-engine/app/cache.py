"""Fingerprint and token-overlap semantic cache for incident investigations."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from app.schemas import InvestigationResponse


def _normalize_for_fingerprint(text: str) -> str:
    """Strip timestamps, numbers, and redacted placeholders to cluster identical failure shapes."""
    normalized = re.sub(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z?", "<TS>", text)
    normalized = re.sub(r"\d+", "<N>", normalized)
    normalized = re.sub(r"\s+", " ", normalized).strip().lower()
    return normalized


@dataclass
class InvestigationCache:
    """In-memory investigation cache tracking hit rate and estimated cost savings."""

    max_entries: int = 128
    _entries: dict[str, InvestigationResponse] = field(default_factory=dict)
    hits: int = 0
    misses: int = 0
    total_saved_usd: float = 0.0

    @staticmethod
    def compute_key(service: str | None, redacted_text: str) -> str:
        canonical = f"{service or 'auto'}::{_normalize_for_fingerprint(redacted_text)}"
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def get(self, service: str | None, redacted_text: str) -> InvestigationResponse | None:
        key = self.compute_key(service, redacted_text)
        cached = self._entries.get(key)
        if cached is not None:
            self.hits += 1
            self.total_saved_usd += cached.estimated_cost_usd
            return cached.model_copy(deep=True)
        self.misses += 1
        return None

    def put(self, service: str | None, redacted_text: str, response: InvestigationResponse) -> None:
        if len(self._entries) >= self.max_entries:
            oldest_key = next(iter(self._entries))
            del self._entries[oldest_key]
        key = self.compute_key(service, redacted_text)
        self._entries[key] = response.model_copy(deep=True)

    def stats(self) -> dict[str, object]:
        total = self.hits + self.misses
        hit_rate = round((self.hits / total) * 100, 1) if total else 0.0
        return {
            "entries": len(self._entries),
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate_pct": hit_rate,
            "estimated_cost_saved_usd": round(self.total_saved_usd, 5),
        }
