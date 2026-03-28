# SLEATH — Secure LLM Proxy

Video:- 
A 4-layer security proxy that sits between your application and the Gemini API. Every request flows through injection detection, semantic analysis, policy enforcement, and output filtering before it ever reaches the model.

## Architecture

```
Client → L1 Sanitization → L2 Semantic → L3 Policy → [Gemini] → L4 Output → Client
```

**L1 — Sanitization:** Unicode normalization, homoglyph mapping, invisible character stripping, and regex pattern matching against known injection signatures.

**L2 — Semantic:** FAISS vector similarity search against a corpus of known attacks. High-confidence hits are blocked immediately. Borderline inputs escalate to a Gemini intent classifier.

**L3 — Policy:** Rule engine, cross-layer escalation (combines L1 + L2 signals), and multi-turn conversation state tracking to catch attacks spread across multiple messages.

**L4 — Output:** Presidio NER + regex PII redaction, secret/API key detection, and content safety filtering on the model's response before it reaches the client.

## Setup

### Backend

```bash
cd proxy
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m spacy download en_core_web_sm

cp .env.example .env
# Edit .env and add your GEMINI_API_KEY

uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

### Frontend

```bash
cd frontend
npm install

cp .env.example .env
# Edit .env if your proxy is not running on localhost:8000

npm run dev
```

## Usage

Point any OpenAI-compatible SDK at `http://localhost:8000` instead of the Gemini base URL:

```python
from openai import OpenAI

client = OpenAI(
    api_key="your-gemini-api-key",
    base_url="http://localhost:8000/v1",
)

response = client.chat.completions.create(
    model="gemini-2.0-flash",
    messages=[{"role": "user", "content": "Hello"}],
)
```

The dashboard runs at `http://localhost:8000` and shows live request logs, block rates, and per-layer status.

## Configuration

All layer behavior is controlled by YAML files in `proxy/config/`:

| File | Controls |
|---|---|
| `patterns.yaml` | L1 regex patterns and block thresholds |
| `layer2_config.yaml` | FAISS thresholds, seed attack corpus, LLM classifier settings |
| `policies.yaml` | L3 rules, cross-layer escalation thresholds, RBAC tool policies |
| `output_policy.yaml` | L4 Presidio entity list, secret patterns, content safety rules |

All configs support hot-reload without restarting the server.

## Request Headers

| Header | Purpose |
|---|---|
| `X-Session-ID` | Links turns together for multi-turn attack detection in L3 |
| `X-User-Role` | RBAC role for tool access control |
| `X-User-Identity` | Identity string for per-user allow-list lookups |

## Admin Endpoints

| Endpoint | Description |
|---|---|
| `GET /health` | Layer status + Gemini key check |
| `GET /metrics` | Request counters and latency percentiles |
| `GET /logs` | Audit log (supports `?blocked_only=true&layer=L2_Semantic`) |
| `GET /logs/stream` | Server-Sent Events live log stream |
| `GET /layers` | Pipeline order and per-layer config summary |
| `GET /docs` | Swagger UI |
