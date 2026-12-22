# UPI Fraud Shield — Python Backend

Real-time UPI fraud detection, intervention, and crowdsourced threat intelligence backend built with FastAPI, Redis, PostgreSQL/SQLAlchemy, ONNX Runtime, SHAP, RapidFuzz, and ReportLab.

## Quick Start

1. Copy environment variables:
   ```bash
   cp .env.example .env
   ```
2. Run the API server (from `backend/`):
   ```bash
   uvicorn app.main:app --reload --port 8000
   ```
3. Check health:
   - `GET /health`
   - `GET /api/v1/health`
4. Run tests:
   ```bash
   pytest
   ```
