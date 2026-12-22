# ScamScanner Architecture

## Backend Domain Layout (`backend/app/`)

- `api/`: Thin FastAPI route handlers (`analyze.py`, `gemini.py`, `health.py`, `incidents.py`, `telemetry.py`, `threat_intelligence.py`, `transactions.py`, `upi_parser.py`, `vpa_reputation.py`, `forum.py`, `intelligence.py`, `report_1930.py`).
- `core/`: Centralized configuration (`config.py`), logging (`logging.py`), and authentication/sanitization (`security.py`).
- `database/`: SQLAlchemy engine/session lifecycle (`connection.py`) and ORM models (`models.py`).
- `schemas/`: Pydantic v2 request and response schemas organized by feature.
- `services/`:
  - `fraud/`: Integrated deterministic firewall (`fraud_firewall.py`), legacy rule firewall (`firewall.py`), and risk scoring (`risk_engine.py`).
  - `vpa/`: UPI URI parser (`upi_parser.py`), Unicode & VPA validator (`vpa_validator.py`), and RapidFuzz brand detector (`brand_detector.py`).
  - `intelligence/`: Redis/Supabase VPA reputation engine (`vpa_reputation_engine.py`), threat intelligence & moderation (`threat_intelligence_service.py`), and forum reputation (`reputation_service.py`).
  - `gemini/`: Database-first Gemini AI fallback investigation (`gemini_service.py`).
  - `ml/`: ONNX inference (`ml_service.py`), async SHAP worker (`shap_service.py`), 12-feature telemetry builder (`ml_feature_builder.py`), and dataset validator (`ml_dataset_validator.py`).
  - `velocity/`: Sliding-window velocity tracker (`transaction_velocity.py`) and money-mule risk engine (`mule_detection.py`).
  - `telemetry/`: Device registration, SIM-change tracking, and user VPA history (`device_intelligence.py`).
  - `incidents/`: 1930 cybercrime incident management (`incident_service.py`) and ReportLab PDF dossier generators (`incident_pdf_service.py`, `pdf_service.py`).
  - `infrastructure/`: Shared Redis connection pool and in-memory fallback (`redis_service.py`).
