# IncidentCopilot — Agentic Root-Cause Analysis Platform (Java + Python)

**IncidentCopilot** is a production-style AI Engineering project combining a **Java 17 Incident Ingestion Gateway** and a **Python FastAPI Agentic AI Engine**. It ingests raw microservice alerts & stack traces, scrubs secrets/PII, runs **Hybrid RAG (BM25 + Vector Similarity + Reciprocal Rank Fusion)** across logs, Git commit diffs, and SRE runbooks, streams step-by-step reasoning via **Server-Sent Events (SSE)**, verifies citation grounding, and validates accuracy with an **automated evaluation harness**.

---

## Architecture

```mermaid
flowchart LR
    UI["Web Dashboard / Alert Webhook"] --> GW["Java 17 Incident Gateway (:8080)\n• SHA-256 Alert Deduplication\n• Incident Lifecycle Store"]
    GW -->|"POST /api/v1/investigate"| AI["Python FastAPI AI Engine (:8000)"]
    UI -->|"SSE /api/v1/investigate/stream"| AI

    subgraph Agent["7-Step Agentic Workflow"]
      S1["1. PII & Secret Redaction Guardrail"] --> S2["2. Semantic Fingerprint Cache"]
      S2 --> S3["3. Stacktrace & Signal Parser"]
      S3 --> S4["4. Hybrid Search (BM25 + Vector RRF)"]
      S4 --> S5["5. Suspect Commit & Runbook Correlation"]
      S5 --> S6["6. Grounded RCA Synthesis (Gemini / Local)"]
      S6 --> S7["7. Citation Faithfulness Verifier"]
    end

    AI --> Agent
```

---

## Key Engineering Highlights (What Recruiters Look For)

1. **Polyglot Microservice Architecture (Java 17 + Python FastAPI)**
   - `java-gateway/`: Zero-dependency Java 17 HTTP service (`HttpServer` + `HttpClient`, `record` models, `ConcurrentHashMap` lifecycle store) that deduplicates alert storms by normalized failure fingerprint (`OPEN` → `INVESTIGATING` → `RCA_READY` → `RESOLVED`).
   - `ai-engine/`: Python 3.11+ FastAPI service orchestrating the 7-step investigation agent with SSE live streaming.
2. **Hybrid Retrieval + Reranking (`ai-engine/app/retrieval.py`)**
   - Combines **BM25** (exact lexical match for Java exceptions like `SQLTransientConnectionException` and line numbers) with **n-gram TF-IDF Cosine Similarity**, fused via **Reciprocal Rank Fusion (RRF)** and service-aware feature reranking.
3. **Security & Grounding Guardrails (`ai-engine/app/guardrails.py`, `agent.py`)**
   - Scrubs database URLs, Bearer JWTs, API keys, emails, and IPv4 addresses *before* synthesis, flags prompt-injection patterns, and rejects hallucinated citation IDs via `verify_citations()`.
4. **Dual-Mode LLM Synthesis (`ai-engine/app/llm_client.py`)**
   - Works **out-of-the-box with zero API keys** using a deterministic grounded synthesizer, and seamlessly upgrades to **Gemini (`google-genai`)** when `GEMINI_API_KEY` is set.
5. **Automated AI Evaluation Suite (`ai-engine/evals/run_evals.py`)**
   - Benchmarks 8 golden production incidents (HikariCP pool exhaustion, Redis `KEYS` timeout, JWKS rotation, Kafka rebalance loop, Python OOM, PostgreSQL deadlock, Qdrant timeout) on Commit Top-1 Accuracy, Runbook Accuracy, PII Redaction Rate, Citation Faithfulness, and P50/P95 Latency.

---

## Project Structure

```text
incident-copilot/
├── ai-engine/
│   ├── app/
│   │   ├── main.py          # FastAPI endpoints, SSE streaming, static dashboard
│   │   ├── agent.py         # 7-step agent state machine + citation verifier
│   │   ├── retrieval.py     # BM25 + Vector Cosine + RRF hybrid retriever
│   │   ├── guardrails.py    # PII/secret redactor & prompt-injection detector
│   │   ├── cache.py         # Failure-fingerprint semantic cache
│   │   ├── llm_client.py    # Gemini API + local grounded synthesis fallback
│   │   └── schemas.py       # Pydantic v2 request/response/eval models
│   ├── data/
│   │   ├── knowledge_base.json
│   │   └── eval_dataset.json
│   ├── evals/run_evals.py   # Automated benchmark CLI & API runner
│   ├── tests/test_incident_copilot.py
│   ├── requirements.txt
│   └── Dockerfile
├── java-gateway/
│   ├── src/main/java/com/incidentcopilot/gateway/
│   │   ├── GatewayServer.java
│   │   ├── IncidentStore.java
│   │   ├── IncidentModels.java
│   │   └── AiEngineClient.java
│   ├── src/test/java/com/incidentcopilot/gateway/GatewaySelfTest.java
│   ├── pom.xml
│   └── Dockerfile
├── frontend/
│   └── index.html           # Interactive dark-mode SSE & Eval Dashboard
├── .github/workflows/ci.yml # CI running pytest, evals, and Java tests
└── docker-compose.yml
```

---

## Quickstart

### 1. Run the Python AI Engine & Web Dashboard
```bash
cd ai-engine
python -m venv .venv
# Windows: .venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
Open **http://localhost:8000** in your browser for the interactive dashboard, or **http://localhost:8000/docs** for OpenAPI/Swagger.

### 2. Run the Java 17 Incident Gateway (Optional / Full Polyglot Flow)
```bash
cd java-gateway
mkdir -p out
javac -d out src/main/java/com/incidentcopilot/gateway/*.java
java -cp out com.incidentcopilot.gateway.GatewayServer
```
Test ingesting an alert through Java (`:8080`) → Python (`:8000`):
```bash
curl -X POST http://localhost:8080/api/incidents \
  -H "Content-Type: application/json" \
  -d '{"service":"order-service","raw_log":"java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available"}'
```

### 3. Run Tests & Automated Evals
```bash
# Python unit + integration tests
cd ai-engine
pytest -v

# Run standalone benchmark eval suite
python -m evals.run_evals

# Java unit tests
cd ../java-gateway
mkdir -p out
javac -d out src/main/java/com/incidentcopilot/gateway/*.java src/test/java/com/incidentcopilot/gateway/*.java
java -ea -cp out com.incidentcopilot.gateway.GatewaySelfTest
```

### 4. Docker Compose (Both Services)
```bash
docker compose up --build
```

---

## Detailed AI Documentation

See [docs/AI_MODELS_AND_MODES.md](docs/AI_MODELS_AND_MODES.md) for a deep dive into:
* How **Local Grounded Mode** vs. **Live Google Gemini Mode** (`gemini-3.8-flash`) work and automatically fall back
* The math and design behind **Hybrid Retrieval** (BM25 + 3-gram Vector Cosine + Reciprocal Rank Fusion + Reranking)
* PII redaction guardrails, failure-fingerprint caching, citation verification, and interview Q&A

---

## Resume Bullet Points (Ready to Customize)

> **IncidentCopilot — Agentic Root-Cause Analysis Platform** | *Python, FastAPI, Java 17, Hybrid RAG, Docker, GitHub Actions*
> * Built a polyglot incident triage platform pairing a **Java 17** alert deduplication gateway (SHA-256 fingerprint collapsing) with a **Python FastAPI** 7-step investigation agent streaming live traces via SSE.
> * Engineered a **hybrid retrieval pipeline** (BM25 + n-gram cosine similarity fused with Reciprocal Rank Fusion) across production logs, Git diffs, and SRE runbooks, achieving high Top-1 suspect commit and runbook recall on an 8-case benchmark suite.
> * Implemented **PII/secret redaction guardrails**, prompt-injection detection, and post-generation **citation verification**, preventing ungrounded claims and protecting DB credentials/JWTs before LLM synthesis.
> * Added failure-fingerprint caching and an automated `pytest` + CI evaluation harness tracking commit accuracy, citation faithfulness, and P95 latency.
