"""Automated evaluation benchmark harness for IncidentCopilot."""

from __future__ import annotations

import json
import math
from pathlib import Path

from app.agent import IncidentAgent
from app.cache import InvestigationCache
from app.retrieval import HybridRetriever
from app.schemas import EvalCaseResult, EvalSummaryResponse, InvestigateRequest


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(int(math.ceil((pct / 100.0) * len(sorted_values))) - 1, len(sorted_values) - 1)
    return round(sorted_values[max(idx, 0)], 2)


def run_benchmark(agent: IncidentAgent, dataset_path: Path) -> EvalSummaryResponse:
    """Run all golden eval cases with cache bypassed to measure true end-to-end quality."""
    cases = json.loads(dataset_path.read_text(encoding="utf-8"))
    results: list[EvalCaseResult] = []

    for case in cases:
        resp = agent.investigate(
            InvestigateRequest(
                incident_id=case["case_id"],
                service=case["service"],
                raw_log=case["raw_log"],
                bypass_cache=True,
            )
        )
        pii_ok = (resp.redaction.findings_count > 0) if case.get("contains_pii") else True
        results.append(
            EvalCaseResult(
                case_id=case["case_id"],
                title=case["title"],
                commit_match=(resp.report.suspect_commit == case["expected_commit"]),
                runbook_match=(resp.report.matched_runbook == case["expected_runbook"]),
                exception_match=(resp.parsed_signal.exception_type == case["expected_exception"]),
                pii_redacted_ok=pii_ok,
                faithfulness_score=resp.citation_verification.faithfulness_score,
                latency_ms=resp.total_latency_ms,
                predicted_commit=resp.report.suspect_commit,
                expected_commit=case["expected_commit"],
                predicted_runbook=resp.report.matched_runbook,
                expected_runbook=case["expected_runbook"],
            )
        )

    n = max(len(results), 1)
    latencies = sorted(r.latency_ms for r in results)

    return EvalSummaryResponse(
        total_cases=len(results),
        commit_top1_accuracy=round(sum(1 for r in results if r.commit_match) / n, 3),
        runbook_top1_accuracy=round(sum(1 for r in results if r.runbook_match) / n, 3),
        exception_parse_accuracy=round(sum(1 for r in results if r.exception_match) / n, 3),
        pii_redaction_rate=round(sum(1 for r in results if r.pii_redacted_ok) / n, 3),
        avg_citation_faithfulness=round(sum(r.faithfulness_score for r in results) / n, 3),
        p50_latency_ms=_percentile(latencies, 50),
        p95_latency_ms=_percentile(latencies, 95),
        results=results,
    )


def main() -> None:
    base_dir = Path(__file__).resolve().parent.parent
    retriever = HybridRetriever(base_dir / "data" / "knowledge_base.json")
    agent = IncidentAgent(retriever=retriever, cache=InvestigationCache())
    summary = run_benchmark(agent, base_dir / "data" / "eval_dataset.json")
    print(json.dumps(summary.model_dump(), indent=2))


if __name__ == "__main__":
    main()
