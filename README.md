# ScamScanner

Real-Time UPI Fraud Detection, Intervention & Crowdsourced Threat Intelligence Ecosystem for India.

## Overview

ScamScanner provides a FastAPI backend combining deterministic UPI security checks, Redis-backed velocity and reputation intelligence, an ONNX LightGBM fraud model with asynchronous SHAP explanations, Gemini AI fallback investigation for unknown VPAs, crowdsourced scam reporting, and 1930 cybercrime / bank nodal officer PDF dossier generation.

## Architecture

```mermaid
flowchart LR
    Clients["Mobile / Browser Extension / Web Portal"] --> API["FastAPI REST API (/api/v1)"]
    API --> VPA["VPA & UPI Parser + Unicode Security + Brand Detector"]
    API --> FW["Integrated Deterministic Fraud Firewall"]
    FW --> Redis["Upstash / Redis (Reputation, Velocity, Gemini Cache)"]
    FW --> DB["Supabase PostgreSQL (Reports, Incidents, Telemetry, Registry)"]
    FW --> ML["ONNX Runtime (12-Feature LightGBM)"]
    FW --> Gemini["Gemini AI Fallback (Unknown VPAs Only)"]
    ML --> SHAP["Async SHAP Background Worker"]
    API --> PDF["ReportLab 1930 & Bank Nodal PDF Dossiers"]
```

## Key Features

- **UPI URI & VPA Security**: Strict `upi://` URI parsing (`PAY`, `COLLECT`, `MANDATE`), syntactic VPA validation, Unicode lookalike/mixed-script/zero-width detection, and RapidFuzz brand impersonation checks.
- **Database-First Intelligence**: Checks Redis cache, blacklists, `vpa_intelligence_records`, `merchant_registry`, and `brand_registry` before falling back to Gemini AI for unknown VPAs.
- **Transaction Velocity & Mule Detection**: Sliding 60-second and 5-minute Redis Sorted Set windows tracking fan-out, inbound-to-outbound passthrough delta, and repeated transfers.
- **ONNX LightGBM & Async SHAP**: Strictly ordered 12-feature ONNX inference without fabricating missing telemetry, paired with an asynchronous SHAP `TreeExplainer` worker.
- **Crowdsourced Threat Intelligence**: Community scam reporting, duplicate-protected voting, rate limiting, and moderator-approved blacklist synchronization.
- **1930 Cybercrime Dossiers**: Victim-prepared incident reporting, validated evidence uploads, audit trails, and ReportLab PDF generation for 1930 / `cybercrime.gov.in` and bank nodal officers.

## Technology Stack

- **Backend**: Python 3.11+, FastAPI, Uvicorn, Pydantic v2, Pydantic Settings
- **Databases & Cache**: Supabase PostgreSQL (SQLAlchemy 2.0), Upstash Redis (`redis-py`)
- **ML & AI**: ONNX Runtime, LightGBM, SHAP, `google-genai`
- **Security & Utilities**: `python-jose` (HS256 JWT), RapidFuzz, ReportLab, Pytest, HTTPX

## Installation & Local Development

```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Start the API server:

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs` and `http://127.0.0.1:8000/redoc`.

## Environment Configuration

Copy `backend/.env.example` to `backend/.env` and configure:
- `DATABASE_URL`: PostgreSQL / Supabase connection string (SQLite fallback for local dev)
- `REDIS_URL`: Redis / Upstash `rediss://` URL (in-memory fallback if unreachable)
- `API_KEY`, `MODERATOR_API_KEY`, `SECRET_KEY`, `REQUIRE_API_KEY`
- `GEMINI_API_KEY`, `GEMINI_MODEL`, `GEMINI_ENABLED`
- `ONNX_MODEL_PATH`, `ONNX_METADATA_PATH`, `LGBM_MODEL_PATH`

Never commit `.env` or real credentials to version control.

## Running Tests

All automated tests run against isolated SQLite databases, offline Redis fallbacks, and mocked Gemini SDK responses:

```bash
cd backend
pytest -q
```

Run by layer:

```bash
pytest tests/unit -v
pytest tests/integration -v
pytest tests/api -v
```

## Deployment

See [docs/deployment.md](docs/deployment.md) for Docker, `docker-compose.yml`, and production security configuration (`ENVIRONMENT=production`).

## Documentation

- [Architecture](docs/architecture.md)
- [API Reference](docs/api-reference.md)
- [ML Pipeline](docs/ml-pipeline.md)
- [Database Schema](docs/database-schema.md)
- [Deployment Guide](docs/deployment.md)
- [Backend API Contract](backend/API_DOCUMENTATION.md)

## Known Limitations

- **No Direct NPCI/Bank Account Verification**: Syntactic VPA validity, brand similarity, and Gemini AI heuristics never prove account ownership, existence, or NPCI registration.
- **Synthetic Training Data**: Synthetic datasets generated for ML training (`backend/ml/datasets/synthetic/`) are not verified real-world VPAs and always carry `source_verified=False` if imported.
- **Advisory Interventions**: ScamScanner provides risk scores, warnings, and victim-prepared 1930 supporting dossiers; it does not freeze bank accounts or submit official I4C complaints automatically.
