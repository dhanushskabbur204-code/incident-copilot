"""Multi-step agentic incident investigation workflow with live step events."""

from __future__ import annotations

import re
import time
import uuid
from collections.abc import Iterator

from app.cache import InvestigationCache
from app.guardrails import redact_sensitive_data
from app.llm_client import synthesize_rca
from app.retrieval import HybridRetriever
from app.schemas import (
    AgentStep,
    CitationVerification,
    InvestigateRequest,
    InvestigationResponse,
    ParsedSignal,
    RetrievedItem,
    RootCauseReport,
)

_JAVA_EXCEPTION_RE = re.compile(r"\b([a-zA-Z0-9_.]*(?:Exception|Error|Timeout))\b")
_LOCATION_RE = re.compile(r"\b([A-Za-z0-9_/.-]+\.(?:java|py):\d+)\b")
_SERVICE_BRACKET_RE = re.compile(r"\[([a-z0-9-]+)\]")


def parse_incident_signal(redacted_text: str, service_hint: str | None = None) -> ParsedSignal:
    """Extract service name, exception class, failing file/line, and severity."""
    service = service_hint
    if not service:
        bracket_match = _SERVICE_BRACKET_RE.search(redacted_text)
        if bracket_match:
            service = bracket_match.group(1)

    if not service:
        lower = redacted_text.lower()
        for candidate in (
            "order-service",
            "payment-service",
            "auth-gateway",
            "notification-worker",
            "ml-feature-api",
            "inventory-service",
            "search-indexer",
        ):
            if candidate in lower:
                service = candidate
                break

    service = service or "unknown-service"

    exc_match = _JAVA_EXCEPTION_RE.search(redacted_text)
    if exc_match:
        exception_type = exc_match.group(1).split(".")[-1]
    elif "slow query" in redacted_text.lower():
        exception_type = "SlowQueryAlert"
    else:
        exception_type = "RuntimeIncident"

    loc_match = _LOCATION_RE.search(redacted_text)
    failing_location = loc_match.group(1) if loc_match else None

    severity = "ERROR"
    upper = redacted_text.upper()
    if "CRITICAL" in upper or "OOMKILLER" in upper:
        severity = "CRITICAL"
    elif "WARN" in upper:
        severity = "WARN"

    keywords = [w for w in re.findall(r"[A-Za-z0-9_]{4,}", redacted_text)[:12]]
    return ParsedSignal(
        service=service,
        exception_type=exception_type,
        failing_location=failing_location,
        severity=severity,  # type: ignore[arg-type]
        keywords=keywords,
    )


def verify_citations(cited_ids: list[str], retrieved: list[RetrievedItem]) -> CitationVerification:
    """Verify every cited doc ID exists in the retrieved evidence set."""
    allowed = {item.doc_id for item in retrieved}
    unique_cited = list(dict.fromkeys(cited_ids))
    verified = [cid for cid in unique_cited if cid in allowed]
    unverified = [cid for cid in unique_cited if cid not in allowed]
    score = len(verified) / len(unique_cited) if unique_cited else 1.0
    return CitationVerification(
        cited_ids=unique_cited,
        verified_ids=verified,
        unverified_ids=unverified,
        faithfulness_score=round(score, 3),
    )


class IncidentAgent:
    """Orchestrates guardrail redaction, hybrid retrieval, synthesis, and citation verification."""

    def __init__(self, retriever: HybridRetriever, cache: InvestigationCache) -> None:
        self.retriever = retriever
        self.cache = cache

    def run_stream(self, request: InvestigateRequest) -> Iterator[tuple[str, dict]]:
        """Execute investigation step-by-step, yielding ('step'|'complete', payload) events."""
        t_start = time.perf_counter()
        incident_id = request.incident_id or f"INC-{uuid.uuid4().hex[:8].upper()}"
        steps: list[AgentStep] = []

        # Step 1: PII / Secret Redaction Guardrail
        t0 = time.perf_counter()
        redaction = redact_sensitive_data(request.raw_log)
        step1 = AgentStep(
            step_number=1,
            name="redact_pii_and_secrets",
            status="warning" if redaction.findings_count > 0 or redaction.injection_flagged else "completed",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            summary=(
                f"Scrubbed {redaction.findings_count} sensitive token(s) "
                f"({', '.join(redaction.categories) or 'none'})."
            ),
            artifacts={
                "findings_count": redaction.findings_count,
                "categories": redaction.categories,
                "injection_flagged": redaction.injection_flagged,
            },
        )
        steps.append(step1)
        yield ("step", step1.model_dump())

        # Step 2: Semantic / Fingerprint Cache Check
        if not request.bypass_cache:
            t0 = time.perf_counter()
            cached = self.cache.get(request.service, redaction.redacted_text)
            if cached is not None:
                cached.cache_hit = True
                cached.report.incident_id = incident_id
                cached.total_latency_ms = round((time.perf_counter() - t_start) * 1000, 2)
                cached_step = AgentStep(
                    step_number=2,
                    name="semantic_cache_lookup",
                    status="cached",
                    duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                    summary="Cache hit on normalized failure fingerprint; skipped redundant LLM synthesis.",
                    artifacts={"saved_usd": cached.estimated_cost_usd},
                )
                cached.steps = [step1, cached_step, *cached.steps[1:]]
                yield ("step", cached_step.model_dump())
                yield ("complete", cached.model_dump())
                return

        # Step 2 (miss): Deterministic Stacktrace & Telemetry Parsing
        t0 = time.perf_counter()
        signal = parse_incident_signal(redaction.redacted_text, request.service)
        step2 = AgentStep(
            step_number=2,
            name="parse_stacktrace",
            status="completed",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            summary=f"Extracted service={signal.service}, exception={signal.exception_type}, severity={signal.severity}.",
            artifacts=signal.model_dump(),
        )
        steps.append(step2)
        yield ("step", step2.model_dump())

        query_text = f"{signal.service} {signal.exception_type} {signal.failing_location or ''} {redaction.redacted_text}"

        # Step 3: Hybrid Search over Historical Logs
        t0 = time.perf_counter()
        log_hits = self.retriever.search(query_text, doc_type="log", service_hint=signal.service, top_k=2)
        step3 = AgentStep(
            step_number=3,
            name="hybrid_search_logs",
            status="completed",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            summary=f"Retrieved {len(log_hits)} historical log cluster(s) via BM25 + Vector RRF.",
            artifacts={"top_ids": [item.doc_id for item in log_hits]},
        )
        steps.append(step3)
        yield ("step", step3.model_dump())

        # Step 4: Correlate Recent Git Commits
        t0 = time.perf_counter()
        commit_hits = self.retriever.search(query_text, doc_type="commit", service_hint=signal.service, top_k=2)
        step4 = AgentStep(
            step_number=4,
            name="correlate_recent_commits",
            status="completed",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            summary=(
                f"Top suspect commit: {commit_hits[0].doc_id} ({commit_hits[0].title})"
                if commit_hits
                else "No candidate commits found."
            ),
            artifacts={"top_ids": [item.doc_id for item in commit_hits]},
        )
        steps.append(step4)
        yield ("step", step4.model_dump())

        # Step 5: Retrieve SRE Runbooks
        t0 = time.perf_counter()
        runbook_hits = self.retriever.search(query_text, doc_type="runbook", service_hint=signal.service, top_k=2)
        top_rb_id = runbook_hits[0].doc_id if runbook_hits else ""
        runbook_steps = self.retriever.get_runbook_steps(top_rb_id)
        step5 = AgentStep(
            step_number=5,
            name="retrieve_sre_runbook",
            status="completed",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            summary=(
                f"Matched runbook {runbook_hits[0].doc_id}: {runbook_hits[0].title}"
                if runbook_hits
                else "No matching runbook found."
            ),
            artifacts={"top_ids": [item.doc_id for item in runbook_hits]},
        )
        steps.append(step5)
        yield ("step", step5.model_dump())

        # Step 6: Grounded RCA Synthesis
        t0 = time.perf_counter()
        synthesis = synthesize_rca(
            signal=signal,
            redacted_log=redaction.redacted_text,
            logs=log_hits,
            commits=commit_hits,
            runbooks=runbook_hits,
            runbook_steps=runbook_steps,
        )
        step6 = AgentStep(
            step_number=6,
            name="synthesize_root_cause",
            status="completed",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            summary=f"Synthesized structured RCA via {synthesis.provider_used} (confidence={synthesis.confidence}).",
            artifacts={"provider": synthesis.provider_used, "citations": synthesis.citations},
        )
        steps.append(step6)
        yield ("step", step6.model_dump())

        # Step 7: Citation Grounding Verification
        t0 = time.perf_counter()
        all_evidence = log_hits + commit_hits + runbook_hits
        verification = verify_citations(synthesis.citations, all_evidence)
        step7 = AgentStep(
            step_number=7,
            name="verify_citation_grounding",
            status="warning" if verification.unverified_ids else "completed",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            summary=(
                f"Verified {len(verification.verified_ids)}/{len(verification.cited_ids)} citations "
                f"(faithfulness={verification.faithfulness_score})."
            ),
            artifacts=verification.model_dump(),
        )
        steps.append(step7)
        yield ("step", step7.model_dump())

        report = RootCauseReport(
            incident_id=incident_id,
            service=signal.service,
            severity=signal.severity,
            suspect_commit=synthesis.suspect_commit
            if synthesis.suspect_commit in {c.doc_id for c in commit_hits}
            else (commit_hits[0].doc_id if commit_hits else None),
            matched_runbook=synthesis.matched_runbook
            if synthesis.matched_runbook in {r.doc_id for r in runbook_hits}
            else (runbook_hits[0].doc_id if runbook_hits else None),
            root_cause_summary=synthesis.root_cause_summary,
            remediation_steps=synthesis.remediation_steps,
            confidence=synthesis.confidence,
            citations=verification.verified_ids,
            provider_used=synthesis.provider_used,
        )

        response = InvestigationResponse(
            report=report,
            parsed_signal=signal,
            redaction=redaction,
            retrieved_evidence=all_evidence,
            citation_verification=verification,
            steps=steps,
            cache_hit=False,
            total_latency_ms=round((time.perf_counter() - t_start) * 1000, 2),
            estimated_cost_usd=synthesis.estimated_cost_usd,
        )
        self.cache.put(request.service, redaction.redacted_text, response)
        yield ("complete", response.model_dump())

    def investigate(self, request: InvestigateRequest) -> InvestigationResponse:
        """Run full investigation synchronously and return the final InvestigationResponse."""
        final_payload: dict | None = None
        for event_type, payload in self.run_stream(request):
            if event_type == "complete":
                final_payload = payload
        assert final_payload is not None
        return InvestigationResponse.model_validate(final_payload)
