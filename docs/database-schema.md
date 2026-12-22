# Database Schema

ScamScanner uses SQLAlchemy 2.0 ORM models defined in `backend/app/database/models.py` targeting PostgreSQL (Supabase) in production and SQLite for isolated tests.

## Core Tables

- `transaction_records`: Audit log of analyzed UPI transactions, risk scores, firewall flags, and ML scores.
- `shap_explanations`: Asynchronous SHAP top feature attributions keyed by `tx_id`.
- `vpa_intelligence_records`: Authoritative or imported VPA intelligence with explicit `source` and `source_verified` provenance.
- `brand_registry`: Curated brand identifiers and categories.
- `merchant_registry`: Merchant VPAs with `source_verified` provenance.
- `scam_reports`, `scam_report_votes`, `threat_intelligence_records`, `report_moderations`: Crowdsourced reporting, duplicate-protected voting, and moderator-approved threat records.
- `cybercrime_incidents`, `incident_evidence`, `incident_dossiers`, `incident_status_history`, `report_1930_dossiers`: 1930 incident tracking, evidence metadata, PDF dossier hashes, and immutable status audit logs.
- `device_records`, `sim_change_records`, `user_vpa_history`, `transaction_telemetry`: Phase 11 device, SIM-change, per-user VPA history, and 12-feature telemetry provenance.
- `blacklist_audit_logs`, `ml_model_registry`, `dataset_import_history`: Audit and operational metadata.
