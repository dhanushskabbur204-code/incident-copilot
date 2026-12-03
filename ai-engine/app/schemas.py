"""Pydantic data schemas for IncidentCopilot investigations and evaluations."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field


class InvestigateRequest(BaseModel):
    """Incoming incident payload from the Java Gateway or Web UI."""

    incident_id: str | None = Field(default=None, description="Optional incident ID from gateway")
    service: str | None = Field(default=None, description="Originating microservice name")
    raw_log: str = Field(..., min_length=5, description="Raw error log or stack trace")
    bypass_cache: bool = Field(default=False, description="Skip semantic cache lookup")


class ParsedSignal(BaseModel):
    """Structured telemetry extracted deterministically from raw logs."""

    service: str
    exception_type: str
    failing_location: str | None = None
    severity: Literal["CRITICAL", "ERROR", "WARN", "INFO"] = "ERROR"
    keywords: list[str] = Field(default_factory=list)


class RedactionReport(BaseModel):
    """Summary of PII and secrets scrubbed before LLM/reasoning layers."""

    redacted_text: str
    findings_count: int = 0
    categories: list[str] = Field(default_factory=list)
    injection_flagged: bool = False


class RetrievedItem(BaseModel):
    """Unified retrieval result from hybrid BM25 + vector RRF search."""

    doc_id: str
    doc_type: Literal["log", "commit", "runbook"]
    service: str
    title: str
    snippet: str
    bm25_score: float
    vector_score: float
    rrf_score: float
    rerank_score: float


class AgentStep(BaseModel):
    """Single traceable step in the agentic investigation workflow."""

    step_number: int
    name: str
    status: Literal["completed", "warning", "cached"] = "completed"
    duration_ms: float
    summary: str
    artifacts: dict[str, object] = Field(default_factory=dict)


class CitationVerification(BaseModel):
    """Verification report checking every cited ID against retrieved context."""

    cited_ids: list[str]
    verified_ids: list[str]
    unverified_ids: list[str]
    faithfulness_score: float = Field(ge=0.0, le=1.0)


class RootCauseReport(BaseModel):
    """Final grounded Root Cause Analysis report returned to clients."""

    incident_id: str
    service: str
    severity: str
    suspect_commit: str | None
    matched_runbook: str | None
    root_cause_summary: str
    remediation_steps: list[str]
    confidence: float = Field(ge=0.0, le=1.0)
    citations: list[str]
    provider_used: str


class InvestigationResponse(BaseModel):
    """Complete investigation response including trace, guardrails, and metrics."""

    report: RootCauseReport
    parsed_signal: ParsedSignal
    redaction: RedactionReport
    retrieved_evidence: list[RetrievedItem]
    citation_verification: CitationVerification
    steps: list[AgentStep]
    cache_hit: bool = False
    total_latency_ms: float
    estimated_cost_usd: float


class EvalCaseResult(BaseModel):
    """Evaluation outcome for a single benchmark incident."""

    case_id: str
    title: str
    commit_match: bool
    runbook_match: bool
    exception_match: bool
    pii_redacted_ok: bool
    faithfulness_score: float
    latency_ms: float
    predicted_commit: str | None
    expected_commit: str
    predicted_runbook: str | None
    expected_runbook: str


class EvalSummaryResponse(BaseModel):
    """Aggregated evaluation report across the benchmark suite."""

    total_cases: int
    commit_top1_accuracy: float
    runbook_top1_accuracy: float
    exception_parse_accuracy: float
    pii_redaction_rate: float
    avg_citation_faithfulness: float
    p50_latency_ms: float
    p95_latency_ms: float
    results: list[EvalCaseResult]
