"""FastAPI server exposing synchronous and SSE streaming investigation & eval endpoints."""

from __future__ import annotations

import json
import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from app.agent import IncidentAgent
from app.cache import InvestigationCache
from app.retrieval import HybridRetriever
from app.schemas import EvalSummaryResponse, InvestigateRequest, InvestigationResponse
from evals.run_evals import run_benchmark

BASE_DIR = Path(__file__).resolve().parent.parent
KB_PATH = BASE_DIR / "data" / "knowledge_base.json"
EVAL_DATASET_PATH = BASE_DIR / "data" / "eval_dataset.json"
FRONTEND_DIR = BASE_DIR.parent / "frontend"

retriever = HybridRetriever(KB_PATH)
cache = InvestigationCache()
agent = IncidentAgent(retriever=retriever, cache=cache)

app = FastAPI(
    title="IncidentCopilot AI Engine",
    version="0.1.0",
    description="Agentic Root-Cause Investigation Engine with Hybrid Retrieval, Guardrails, and Evals",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/")
def serve_dashboard():
    """Serve the interactive IncidentCopilot Web Dashboard."""
    index_file = FRONTEND_DIR / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return {"service": "incident-copilot-ai-engine", "docs": "/docs"}


@app.get("/health")
def health() -> dict[str, object]:
    """Liveness and configuration status endpoint."""
    return {
        "status": "ok",
        "service": "incident-copilot-ai-engine",
        "indexed_docs": len(retriever.docs),
        "llm_mode": "gemini" if os.getenv("GEMINI_API_KEY") else "local-grounded-synthesizer",
    }


@app.get("/api/v1/samples")
def list_sample_incidents() -> list[dict]:
    """Return realistic sample incidents (from eval dataset) for one-click UI demos."""
    return json.loads(EVAL_DATASET_PATH.read_text(encoding="utf-8"))


@app.post("/api/v1/investigate", response_model=InvestigationResponse)
def investigate_incident(payload: InvestigateRequest) -> InvestigationResponse:
    """Investigate an incident synchronously and return a citation-verified RCA."""
    return agent.investigate(payload)


@app.post("/api/v1/investigate/stream")
def investigate_incident_stream(payload: InvestigateRequest) -> StreamingResponse:
    """Stream live agent steps and final RCA over Server-Sent Events (SSE)."""

    def event_generator():
        for event_type, data in agent.run_stream(payload):
            yield f"event: {event_type}\ndata: {json.dumps(data)}\n\n"

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.post("/api/v1/evals/run", response_model=EvalSummaryResponse)
def run_eval_suite() -> EvalSummaryResponse:
    """Execute the automated benchmark evaluation harness across golden incidents."""
    return run_benchmark(agent=agent, dataset_path=EVAL_DATASET_PATH)


@app.get("/api/v1/metrics")
def get_metrics() -> dict[str, object]:
    """Expose semantic cache & retrieval metrics for observability."""
    return {
        "indexed_documents": len(retriever.docs),
        "cache": cache.stats(),
    }
