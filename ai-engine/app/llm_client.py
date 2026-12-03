"""Pluggable LLM synthesis layer supporting Gemini API and deterministic offline mode."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass

from app.schemas import ParsedSignal, RetrievedItem


@dataclass
class SynthesisOutput:
    """Structured synthesis result returned before citation verification."""

    suspect_commit: str | None
    matched_runbook: str | None
    root_cause_summary: str
    remediation_steps: list[str]
    confidence: float
    citations: list[str]
    provider_used: str
    estimated_cost_usd: float


def _build_prompt(
    signal: ParsedSignal,
    redacted_log: str,
    logs: list[RetrievedItem],
    commits: list[RetrievedItem],
    runbooks: list[RetrievedItem],
) -> str:
    evidence_lines = []
    for item in logs + commits + runbooks:
        evidence_lines.append(
            f"[{item.doc_id}] ({item.doc_type}, service={item.service}, rerank={item.rerank_score}): "
            f"{item.title} | {item.snippet}"
        )

    return (
        "You are IncidentCopilot, a senior SRE & AI Root-Cause Investigator.\n"
        "Analyze the redacted incident log and ONLY cite IDs present in the Evidence section.\n"
        "Return strict JSON with keys: suspect_commit, matched_runbook, root_cause_summary, "
        "remediation_steps (list of strings), confidence (0.0-1.0), citations (list of doc_ids).\n\n"
        f"Parsed Signal: service={signal.service}, exception={signal.exception_type}, "
        f"location={signal.failing_location}, severity={signal.severity}\n"
        f"Redacted Log:\n{redacted_log}\n\n"
        "Evidence:\n" + "\n".join(evidence_lines)
    )


def synthesize_rca(
    signal: ParsedSignal,
    redacted_log: str,
    logs: list[RetrievedItem],
    commits: list[RetrievedItem],
    runbooks: list[RetrievedItem],
    runbook_steps: list[str],
) -> SynthesisOutput:
    """Synthesize a grounded RCA report using Gemini API (if configured) or local grounded engine."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    provider_pref = os.getenv("LLM_PROVIDER", "auto").strip().lower()

    if api_key and provider_pref != "local":
        try:
            from google import genai  # type: ignore

            model_name = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")
            client = genai.Client(api_key=api_key)
            prompt = _build_prompt(signal, redacted_log, logs, commits, runbooks)
            response = client.models.generate_content(
                model=model_name,
                contents=prompt,
                config={"response_mime_type": "application/json"},
            )
            payload = json.loads(response.text)
            return SynthesisOutput(
                suspect_commit=payload.get("suspect_commit"),
                matched_runbook=payload.get("matched_runbook"),
                root_cause_summary=str(payload["root_cause_summary"]),
                remediation_steps=list(payload.get("remediation_steps") or runbook_steps),
                confidence=float(payload.get("confidence", 0.88)),
                citations=list(payload.get("citations") or []),
                provider_used=f"gemini:{model_name}",
                estimated_cost_usd=0.00042,
            )
        except Exception:
            # Graceful fallback to local grounded synthesizer if SDK/network fails
            pass

    top_log = logs[0] if logs else None
    top_commit = commits[0] if commits else None
    top_runbook = runbooks[0] if runbooks else None

    citations = [item.doc_id for item in [top_log, top_commit, top_runbook] if item is not None]
    commit_phrase = (
        f"Recent change {top_commit.doc_id} ('{top_commit.title}') matches the failure in {signal.service}: "
        f"{top_commit.snippet}"
        if top_commit
        else f"No matching commit diff was found for {signal.service}."
    )
    runbook_phrase = (
        f"Mapped to runbook {top_runbook.doc_id} ({top_runbook.title})."
        if top_runbook
        else "No matching runbook found."
    )
    log_phrase = (
        f"Corroborated by historical cluster {top_log.doc_id}."
        if top_log
        else ""
    )

    summary = (
        f"Detected {signal.exception_type} in {signal.service}"
        + (f" at {signal.failing_location}" if signal.failing_location else "")
        + f". {commit_phrase} {runbook_phrase} {log_phrase}"
    ).strip()

    confidence = 0.72
    if top_commit and top_commit.service == signal.service:
        confidence += 0.12
    if top_runbook and top_runbook.service == signal.service:
        confidence += 0.10

    return SynthesisOutput(
        suspect_commit=top_commit.doc_id if top_commit else None,
        matched_runbook=top_runbook.doc_id if top_runbook else None,
        root_cause_summary=summary,
        remediation_steps=runbook_steps
        or [
            "1. Inspect recent deployment diffs on the failing service.",
            "2. Roll back suspect commit or apply service-specific circuit breaker.",
        ],
        confidence=round(min(confidence, 0.96), 2),
        citations=citations,
        provider_used="local-grounded-synthesizer",
        estimated_cost_usd=0.00018,
    )
