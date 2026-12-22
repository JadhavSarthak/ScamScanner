# API Reference

The full endpoint contract, request/response schemas, and authentication rules are documented in [backend/API_DOCUMENTATION.md](../backend/API_DOCUMENTATION.md) and served interactively via FastAPI:

- Swagger UI: `/docs`
- ReDoc: `/redoc`
- OpenAPI JSON: `/openapi.json`

## Endpoint Groups

- **Health**: `GET /health`, `GET /api/v1/health`
- **Integrated Analysis**: `POST /api/v1/analyze`
- **UPI & VPA**: `POST /api/v1/parse-upi`, `POST /api/v1/validate-vpa`, `POST /api/v1/analyze-brand`
- **Gemini AI Investigation**: `POST /api/v1/gemini/analyze-vpa`, `GET /api/v1/gemini/metrics`
- **VPA Reputation**: `GET /api/v1/vpa-reputation/{vpa}`, `POST /api/v1/vpa-reputation/report`
- **Transaction Velocity & Mule Risk**: `POST /api/v1/transactions/record`, `GET /api/v1/transactions/velocity/{vpa}`, `GET /api/v1/transactions/mule-risk/{vpa}`
- **Threat Intelligence & Moderation**: `POST /api/v1/threat-intelligence/reports`, `POST /api/v1/threat-intelligence/reports/{report_id}/vote`, `GET /api/v1/threat-intelligence/lookup/{vpa}`, `GET /api/v1/threat-intelligence/feed`, `GET /api/v1/threat-intelligence/moderation/pending`, `POST /api/v1/threat-intelligence/moderation/{report_id}`
- **Devices & Telemetry (JWT Protected)**: `POST /api/v1/devices/register`, `GET /api/v1/devices`, `POST /api/v1/telemetry/transaction`, `POST /api/v1/telemetry/sim-change`, `GET /api/v1/telemetry/features/{transaction_id}`
- **1930 Cybercrime Incidents & Dossiers (JWT Protected)**: `POST /api/v1/incidents`, `GET /api/v1/incidents`, `GET /api/v1/incidents/{incident_id}`, `PATCH /api/v1/incidents/{incident_id}/status`, `POST /api/v1/incidents/{incident_id}/evidence`, `POST /api/v1/incidents/{incident_id}/generate-dossier`, `GET /api/v1/incidents/{incident_id}/dossiers/{dossier_id}/download`
- **Legacy/Supporting Routes**: `/api/v1/forum/*`, `/api/v1/intelligence/*`, `/api/v1/reports/1930*`
