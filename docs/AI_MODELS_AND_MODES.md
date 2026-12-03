# IncidentCopilot — AI Models, Modes & Architecture Guide

This document explains **every AI/ML component** in IncidentCopilot, **how the two execution modes (`Local` vs. `Gemini`) work**, and **why each design choice was made** for production reliability and technical interviews.

---

## 1. High-Level Mode Selection Flow

IncidentCopilot separates **Retrieval & Guardrails** (always fast, local, deterministic) from **RCA Synthesis** (pluggable between offline deterministic mode and live Google Gemini).

```mermaid
flowchart TD
    Req["Incoming Incident Log"] --> Guard["1. PII & Secret Redaction (guardrails.py)"]
    Guard --> Cache{"2. Fingerprint Cache Hit?\n(cache.py)"}
    Cache -- "Yes" --> OutCached["Return Cached RCA ($0.00 extra cost)"]
    Cache -- "No" --> Parse["3. Stacktrace Signal Parser (agent.py)"]
    Parse --> Hybrid["4. Hybrid Retrieval: BM25 + 3-gram Vector + RRF (retrieval.py)"]
    Hybrid --> ModeCheck{"GEMINI_API_KEY set AND\nLLM_PROVIDER != 'local'?"}

    ModeCheck -- "Yes" --> Gemini["5a. Google Gemini Mode\n(google-genai: gemini-3.8-flash JSON output)"]
    Gemini -- "Success" --> Verify["6. Citation Grounding Verifier (agent.py)"]
    Gemini -- "API / Network Error" --> Local["5b. Local Grounded Synthesizer\n(Deterministic fallback)"]

    ModeCheck -- "No" --> Local
    Local --> Verify
    Verify --> Out["7. Verified RootCauseReport"]
```

---

## 2. How the Two Synthesis Modes Work (`ai-engine/app/llm_client.py`)

### Mode A: Local Grounded Synthesizer (`local-grounded-synthesizer`)
* **When it runs:** Default mode whenever `GEMINI_API_KEY` is unset/empty, when `LLM_PROVIDER=local`, or automatically as a safe fallback if a Gemini API call fails.
* **How it works:**
  1. Takes the top-ranked evidence returned by the Hybrid Retriever: `logs[0]`, `commits[0]`, and `runbooks[0]`.
  2. Constructs a grounded Root-Cause Summary directly from the parsed exception/service/location and the top matching commit diff, historical log cluster, and runbook title.
  3. Attaches the exact remediation steps stored for the matched runbook (`get_runbook_steps()`).
  4. Computes a calibrated heuristic confidence score:
     * Base score: `0.72`
     * `+0.12` if `commits[0].service == parsed_signal.service`
     * `+0.10` if `runbooks[0].service == parsed_signal.service`
     * Capped at `0.96`
  5. Records `provider_used = "local-grounded-synthesizer"` and `estimated_cost_usd = 0.00018`.
* **Why it matters:** Recruiters, CI pipelines (`pytest`), and offline evaluators can run the entire platform end-to-end with **zero API keys**, deterministic outputs, and sub-10ms latency.

### Mode B: Live Google Gemini Mode (`gemini:gemini-3.8-flash`)
* **When it runs:** Whenever `GEMINI_API_KEY` is set and `LLM_PROVIDER` is not `"local"`.
* **SDK & Model:** Uses the official **`google-genai`** Python SDK (`from google import genai`) and defaults to **`gemini-3.8-flash`** (overridable via `GEMINI_MODEL`).
* **How it works:**
  1. Builds a strict grounding prompt containing:
     * `ParsedSignal` (`service`, `exception_type`, `failing_location`, `severity`)
     * **Redacted** log text (secrets already scrubbed!)
     * Formatted evidence lines from retrieved `log`, `commit`, and `runbook` documents with their `[doc_id]` tags and rerank scores.
  2. Calls `client.models.generate_content(...)` with `config={"response_mime_type": "application/json"}` so Gemini returns structured JSON containing:
     * `suspect_commit`
     * `matched_runbook`
     * `root_cause_summary`
     * `remediation_steps`
     * `confidence`
     * `citations`
  3. Records `provider_used = "gemini:<model_name>"` and `estimated_cost_usd = 0.00042`.
  4. Passes the LLM response into the **Citation Grounding Verifier** so any hallucinated IDs or unverified commits are caught before returning to the user.

### Comparison of Modes

| Feature | Local Grounded Mode | Live Gemini Mode |
| :--- | :--- | :--- |
| **Provider ID** | `local-grounded-synthesizer` | `gemini:gemini-3.8-flash` |
| **API Key Required?** | No | Yes (`GEMINI_API_KEY`) |
| **Network Dependency** | None (100% offline) | Calls Google Gemini API |
| **Retrieval Engine** | Hybrid BM25 + Vector RRF | Hybrid BM25 + Vector RRF |
| **Guardrails & Citation Check** | Active | Active |
| **Best Used For** | CI tests, demos, zero-cost runs | Novel/unseen log phrasing & nuanced synthesis |

---

## 3. Detailed Explanation of the Retrieval & Ranking Model (`ai-engine/app/retrieval.py`)

Pure vector embeddings often struggle with software logs because exact error codes (like `SQLTransientConnectionException` or `OrderRepository.java:84`) look "similar" to other Java errors in embedding space. IncidentCopilot uses **Hybrid Retrieval + RRF + Feature Reranking**:

### Step 1: CamelCase-Aware Tokenization (`_tokenize`)
Splits identifiers on punctuation *and* CamelCase boundaries. For example:
* `SQLTransientConnectionException` expands to `sqltransientconnectionexception`, `sql`, `transient`, `connection`, `exception`.
* This lets queries match both exact class names and partial keywords in commit diffs or runbooks.

### Step 2: BM25 Lexical Scoring (`_bm25_score`)
Ranks documents using Okapi BM25 with standard tuning constants **`k1 = 1.5`** and **`b = 0.75`**:
* Rewards rare, high-signal terms (like `HikariPool` or `JwksKeyResolver`) via Inverse Document Frequency (IDF).
* Normalizes for document length (`dl / avg_dl`) so long runbooks do not unfairly beat short commit diffs.

### Step 3: Character 3-Gram TF-IDF Vector Cosine Similarity (`_char_ngrams`, `_cosine_similarity`)
* Breaks text into sliding 3-character sequences (`n = 3`) weighted by sublinear term frequency (`1 + log(count)`) and n-gram IDF.
* Measures cosine similarity between the query vector and every indexed document vector.
* **Why character 3-grams?** They catch partial spellings, snake_case/camelCase variations, file paths, and noisy log fragments without requiring external GPU embedding weights.

### Step 4: Reciprocal Rank Fusion (`RRF`)
Instead of naively adding raw BM25 scores and cosine scores (which live on different numeric scales), `HybridRetriever` converts each into rank positions and fuses them with **`rrf_k = 60`**:

$$\text{RRF}(d) = \frac{1}{60 + \text{rank}_{\text{BM25}}(d)} + \frac{1}{60 + \text{rank}_{\text{vector}}(d)}$$

### Step 5: Feature-Aware Reranker
Refines the top candidates using domain signals:

$$\text{rerank\_score}(d) = \text{RRF}(d) + \text{service\_bonus} + 0.015 \times \text{exact\_overlap}$$

* `service_bonus` = `0.025` when `doc.service == service_hint` (strongly favors commits/runbooks belonging to the failing microservice).
* `exact_overlap` = fraction of unique query tokens present in the document.

---

## 4. Guardrails, Caching & Grounding Verification

### A. PII & Secret Redaction (`ai-engine/app/guardrails.py`)
Runs **Step 1** before caching or calling any LLM:
1. **Regex Scrubbing** (ordered so composite URLs with embedded IPs are redacted cleanly first):
   * `database_url` (`postgresql://...`, `mysql://...`, `mongodb://...`, `redis://...`) → `[REDACTED_DB_URL]`
   * `bearer_jwt` (`Bearer <header>.<payload>.<sig>`) → `Bearer [REDACTED_JWT]`
   * `api_key` (`sk-live-...`, `sk-test-...`, `sk-proj-...`, `AIza...`) → `[REDACTED_API_KEY]`
   * `email` → `[REDACTED_EMAIL]`
   * `ipv4` → `[REDACTED_IP]`
2. **Prompt Injection Detection:** Flags phrases like `"ignore previous instructions"`, `"system: you are now"`, or `"exfiltrate secrets/env/keys"` and prepends `[GUARDRAIL_NOTICE: Potential prompt injection pattern neutralized]`.

### B. Failure-Fingerprint Cache (`ai-engine/app/cache.py`)
* Strips ISO timestamps (`<TS>`) and all digits (`<N>`) from the redacted log, combines with `service`, and computes a SHA-256 key.
* Example: `RedisCommandTimeoutException after 500ms` at `09:42:11Z` and `RedisCommandTimeoutException after 650ms` at `11:18:45Z` produce the **same cache key** (`cache_hit = true`), avoiding redundant synthesis cost.
* Bounded LRU-style eviction at `max_entries = 128`.

### C. Citation Grounding Verifier (`verify_citations` in `ai-engine/app/agent.py`)
* Collects the set of allowed `doc_id`s from `log_hits + commit_hits + runbook_hits`.
* Checks every citation returned by the synthesizer:
  * `verified_ids` = citations present in retrieved evidence.
  * `unverified_ids` = any hallucinated IDs.
  * `faithfulness_score = len(verified_ids) / len(unique_cited)` (`1.0` when all citations are grounded).
* Also enforces that `suspect_commit` and `matched_runbook` in `RootCauseReport` belong to retrieved candidates, preventing fabricated commit SHAs.

---

## 5. Automated Evaluation Harness (`ai-engine/evals/run_evals.py`)

Runs against 8 labeled production incidents in `ai-engine/data/eval_dataset.json` with `bypass_cache=True` and reports:
* `commit_top1_accuracy` — Did the agent identify the exact root-cause commit?
* `runbook_top1_accuracy` — Did it match the exact SRE runbook?
* `exception_parse_accuracy` — Did it parse the exact exception/alert type?
* `pii_redaction_rate` — Were all injected secrets/PII scrubbed on flagged cases?
* `avg_citation_faithfulness` — Average ratio of verified vs. total citations.
* `p50_latency_ms` / `p95_latency_ms` — Median and tail end-to-end investigation latency.

Observed baseline in Local Mode (`python -m evals.run_evals`):
* **Commit Top-1 Accuracy:** `1.0` (8/8)
* **Runbook Top-1 Accuracy:** `1.0` (8/8)
* **Exception Parse Accuracy:** `1.0` (8/8)
* **PII Redaction Rate:** `1.0` (100%)
* **Avg Citation Faithfulness:** `1.0` (100%)
* **P50 / P95 Latency:** `5.02 ms` / `6.45 ms`

---

## 6. How to Switch Modes

### PowerShell (Windows)
```powershell
# Local Mode (default — no API key needed)
$env:LLM_PROVIDER="local"
powershell -ExecutionPolicy Bypass -File .\start-local.ps1

# Live Gemini Mode
$env:LLM_PROVIDER="auto"
$env:GEMINI_API_KEY="your-api-key-here"
$env:GEMINI_MODEL="gemini-3.8-flash"
powershell -ExecutionPolicy Bypass -File .\start-local.ps1
```

Check active mode at any time via `GET http://localhost:8000/health` (`"llm_mode": "gemini"` vs. `"local-grounded-synthesizer"`).

---

## 7. Quick Interview Q&A Cheat Sheet

* **Q: Why use Hybrid Search (BM25 + Vector) instead of only Vector Embeddings?**  
  *A: Logs contain exact class names, line numbers, and error codes (`SQLTransientConnectionException`, `JwksKeyResolver.java:42`) that need exact lexical matching (BM25), while runbook descriptions use natural language (semantic similarity). RRF merges both without score-scaling issues.*
* **Q: How do you prevent LLM hallucinations?**  
  *A: Three layers: (1) ground the prompt strictly on top-k retrieved evidence, (2) validate structured JSON schema with Pydantic, and (3) run `verify_citations()` post-generation to reject any unretrieved commit SHA or doc ID.*
* **Q: Why put a Java Gateway in front of Python?**  
  *A: In enterprise backend environments, Java handles high-concurrency alert ingestion, schema validation, and SHA-256 fingerprint deduplication during alert storms before calling the Python AI engine over HTTP.*
