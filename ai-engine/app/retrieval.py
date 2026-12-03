"""Hybrid Retrieval Engine: BM25 + Character/Token Cosine Vector Search + RRF + Reranking."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from app.schemas import RetrievedItem

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")


def _tokenize(text: str) -> list[str]:
    """Tokenize identifiers, CamelCase names, and dotted package segments."""
    raw_tokens = _TOKEN_RE.findall(text)
    expanded: list[str] = []
    for tok in raw_tokens:
        lower = tok.lower()
        expanded.append(lower)
        # Split CamelCase identifiers (e.g. SQLTransientConnectionException -> sql, transient, ...)
        parts = re.findall(r"[A-Z]+(?=[A-Z][a-z]|\b)|[A-Z]?[a-z]+|\d+", tok)
        if len(parts) > 1:
            expanded.extend(p.lower() for p in parts)
    return expanded


def _char_ngrams(text: str, n: int = 3) -> Counter[str]:
    """Build normalized character n-gram bag for lightweight dense-like semantic matching."""
    cleaned = re.sub(r"\s+", " ", text.lower()).strip()
    if len(cleaned) < n:
        return Counter([cleaned]) if cleaned else Counter()
    return Counter(cleaned[i : i + n] for i in range(len(cleaned) - n + 1))


def _cosine_similarity(vec_a: dict[str, float], vec_b: dict[str, float]) -> float:
    """Compute cosine similarity between two sparse weighted vectors."""
    if not vec_a or not vec_b:
        return 0.0
    if len(vec_a) > len(vec_b):
        vec_a, vec_b = vec_b, vec_a
    dot = sum(val * vec_b.get(k, 0.0) for k, val in vec_a.items())
    norm_a = math.sqrt(sum(v * v for v in vec_a.values()))
    norm_b = math.sqrt(sum(v * v for v in vec_b.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


@dataclass(frozen=True)
class IndexedDoc:
    """Internal representation of an indexed log, commit, or runbook document."""

    doc_id: str
    doc_type: Literal["log", "commit", "runbook"]
    service: str
    title: str
    snippet: str
    full_text: str
    tokens: list[str]
    token_counts: Counter[str]
    ngram_vec: dict[str, float]


class HybridRetriever:
    """Fuses BM25 lexical matching with n-gram cosine similarity via Reciprocal Rank Fusion."""

    def __init__(self, kb_path: Path, k1: float = 1.5, b: float = 0.75, rrf_k: int = 60) -> None:
        self.k1 = k1
        self.b = b
        self.rrf_k = rrf_k
        self.docs: list[IndexedDoc] = []
        self._idf: dict[str, float] = {}
        self._avg_dl: float = 1.0
        self._raw_kb: dict[str, list[dict]] = {}
        self._load_and_index(kb_path)

    def _load_and_index(self, kb_path: Path) -> None:
        raw = json.loads(kb_path.read_text(encoding="utf-8"))
        self._raw_kb = raw

        staged: list[tuple[str, Literal["log", "commit", "runbook"], str, str, str, str]] = []
        for entry in raw.get("logs", []):
            full = f"{entry['id']} {entry['service']} {entry['message']} {entry.get('stack_trace', '')} {' '.join(entry.get('tags', []))}"
            staged.append((entry["id"], "log", entry["service"], entry["message"][:110], entry["message"], full))

        for entry in raw.get("commits", []):
            files = " ".join(entry.get("files_changed", []))
            full = f"{entry['sha']} {entry['service']} {entry['title']} {entry['diff_summary']} {files}"
            staged.append((entry["sha"], "commit", entry["service"], entry["title"], entry["diff_summary"], full))

        for entry in raw.get("runbooks", []):
            symptoms = " ".join(entry.get("symptoms", []))
            steps = " ".join(entry.get("remediation_steps", []))
            full = f"{entry['id']} {entry['service']} {entry['title']} {symptoms} {entry['root_cause_pattern']} {steps}"
            staged.append((entry["id"], "runbook", entry["service"], entry["title"], entry["root_cause_pattern"], full))

        df: Counter[str] = Counter()
        ngram_df: Counter[str] = Counter()
        tokenized_docs: list[tuple[tuple[str, Literal["log", "commit", "runbook"], str, str, str, str], list[str], Counter[str]]] = []

        for item in staged:
            tokens = _tokenize(item[5])
            ngrams = _char_ngrams(item[5])
            df.update(set(tokens))
            ngram_df.update(ngrams.keys())
            tokenized_docs.append((item, tokens, ngrams))

        n_docs = max(len(tokenized_docs), 1)
        self._avg_dl = sum(len(t) for _, t, _ in tokenized_docs) / n_docs
        self._idf = {
            term: math.log(1.0 + (n_docs - freq + 0.5) / (freq + 0.5))
            for term, freq in df.items()
        }
        self._ngram_idf = {
            gram: math.log((n_docs + 1.0) / (freq + 1.0)) + 1.0
            for gram, freq in ngram_df.items()
        }

        self.docs = []
        for (doc_id, doc_type, service, title, snippet, full), tokens, ngrams in tokenized_docs:
            ngram_vec = {
                g: (1.0 + math.log(cnt)) * self._ngram_idf.get(g, 1.0)
                for g, cnt in ngrams.items()
            }
            self.docs.append(
                IndexedDoc(
                    doc_id=doc_id,
                    doc_type=doc_type,
                    service=service,
                    title=title,
                    snippet=snippet,
                    full_text=full,
                    tokens=tokens,
                    token_counts=Counter(tokens),
                    ngram_vec=ngram_vec,
                )
            )

    def _bm25_score(self, query_tokens: list[str], doc: IndexedDoc) -> float:
        score = 0.0
        dl = max(len(doc.tokens), 1)
        for term in set(query_tokens):
            tf = doc.token_counts.get(term, 0)
            if tf == 0:
                continue
            idf = self._idf.get(term, 0.0)
            denom = tf + self.k1 * (1.0 - self.b + self.b * (dl / self._avg_dl))
            score += idf * ((tf * (self.k1 + 1.0)) / denom)
        return score

    def _query_ngram_vec(self, query: str) -> dict[str, float]:
        ngrams = _char_ngrams(query)
        return {
            g: (1.0 + math.log(cnt)) * self._ngram_idf.get(g, 1.0)
            for g, cnt in ngrams.items()
        }

    def search(
        self,
        query: str,
        doc_type: Literal["log", "commit", "runbook"] | None = None,
        service_hint: str | None = None,
        top_k: int = 3,
    ) -> list[RetrievedItem]:
        """Run hybrid BM25 + vector search, fuse via RRF, and apply feature reranking."""
        candidates = [d for d in self.docs if doc_type is None or d.doc_type == doc_type]
        if not candidates:
            return []

        q_tokens = _tokenize(query)
        q_vec = self._query_ngram_vec(query)

        bm25_scores = {d.doc_id: self._bm25_score(q_tokens, d) for d in candidates}
        vec_scores = {d.doc_id: _cosine_similarity(q_vec, d.ngram_vec) for d in candidates}

        bm25_ranked = sorted(candidates, key=lambda d: bm25_scores[d.doc_id], reverse=True)
        vec_ranked = sorted(candidates, key=lambda d: vec_scores[d.doc_id], reverse=True)

        bm25_rank_map = {d.doc_id: idx + 1 for idx, d in enumerate(bm25_ranked)}
        vec_rank_map = {d.doc_id: idx + 1 for idx, d in enumerate(vec_ranked)}

        results: list[RetrievedItem] = []
        for doc in candidates:
            rrf = (1.0 / (self.rrf_k + bm25_rank_map[doc.doc_id])) + (
                1.0 / (self.rrf_k + vec_rank_map[doc.doc_id])
            )
            service_bonus = 0.025 if service_hint and doc.service == service_hint else 0.0
            exact_overlap = len(set(q_tokens) & set(doc.tokens)) / max(len(set(q_tokens)), 1)
            rerank = rrf + service_bonus + 0.015 * exact_overlap

            results.append(
                RetrievedItem(
                    doc_id=doc.doc_id,
                    doc_type=doc.doc_type,
                    service=doc.service,
                    title=doc.title,
                    snippet=doc.snippet,
                    bm25_score=round(bm25_scores[doc.doc_id], 4),
                    vector_score=round(vec_scores[doc.doc_id], 4),
                    rrf_score=round(rrf, 5),
                    rerank_score=round(rerank, 5),
                )
            )

        results.sort(key=lambda item: item.rerank_score, reverse=True)
        return results[:top_k]

    def get_runbook_steps(self, runbook_id: str) -> list[str]:
        """Look up full remediation steps for a verified runbook ID."""
        for rb in self._raw_kb.get("runbooks", []):
            if rb["id"] == runbook_id:
                return list(rb.get("remediation_steps", []))
        return []

    def get_commit_details(self, sha: str) -> dict | None:
        """Look up raw commit metadata by SHA."""
        for commit in self._raw_kb.get("commits", []):
            if commit["sha"] == sha:
                return commit
        return None
