# ScamScanner Backend API Documentation

**Base URL:** `http://<host>:8000`  
**Versioned Prefix:** `/api/v1`  
**Interactive Docs:** `GET /docs` (Swagger UI) · `GET /openapi.json` (OpenAPI 3.1)

## Authentication & Security Headers
- **API Key (`X-API-Key`):** Required on API-key protected endpoints when `REQUIRE_API_KEY=true` (always `true` in `production`).
- **Moderator Key (`X-API-Key`):** Strictly required on `/api/v1/threat-intelligence/moderation/*` using `MODERATOR_API_KEY` (or `API_KEY` fallback).
- **Bearer JWT (`Authorization: Bearer <token>`):** Required on all user-scoped `/api/v1/devices/*`, `/api/v1/telemetry/*`, and `/api/v1/incidents/*` (in `production`). Tokens are HS256-signed with `SECRET_KEY` and carry the `sub` (`user_id`) claim.
- **Standard Security Headers:** All responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, and `Cache-Control: no-store` on `/api/v1/*`.
- **Request Size Limit:** Requests exceeding `MAX_REQUEST_BODY_BYTES` (`6 MB` default) return `413 Content Too Large`.

---

## 1. Health & Diagnostics
| Method | Endpoint | Auth | Description | Responses |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Root health & dependency readiness (`database`, `redis`, `ml_model`, `shap`) | `200` |
| `GET` | `/api/v1/health` | Public | Versioned health & dependency readiness | `200` |

---

## 2. UPI Parsing, VPA Validation & Brand Analysis
| Method | Endpoint | Auth | Request Body | Responses |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/parse-upi` | Public | `{"upi_uri": "upi://pay?..."}` | `200`, `422` |
| `POST` | `/api/v1/validate-vpa` | Public | `{"vpa": "user@okaxis"}` | `200`, `422` |
| `POST` | `/api/v1/analyze-brand` | Public | `{"vpa": "hdfc-refund@okaxis"}` | `200`, `422` |

---

## 3. Integrated Fraud Analysis (`POST /api/v1/analyze`)
- **Auth:** `X-API-Key` (when `REQUIRE_API_KEY=true`)
- **Request:**
```json
{
  "transaction_id": "TXN_10001",
  "upi_uri": "upi://pay?pa=besc0m@okaxis&pn=BESCOM&am=2400&cu=INR",
  "amount": 2400,
  "intent_source": "browser",
  "sender_vpa": "payer@okicici",
  "is_new_vpa": true,
  "sim_changed_24h": false,
  "is_new_device": false,
  "is_odd_hour": false
}
```
*(Optional telemetry fields `is_new_vpa`, `sim_changed_24h`, `is_new_device` are never fabricated if omitted; ONNX ML inference is skipped with `SKIPPED_MISSING_FEATURES` while deterministic firewall rules still execute.)*
- **Response (`200 OK`):** `transaction_id`, `risk_score` (`0.0–1.0`), `risk_level` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), `firewall_decision` (`ALLOW`, `WARN`, `BLOCK`), `triggered_rules`, `risk_indicators`, `explanations`, `ml_prediction`, `explanation_status` (`PENDING` | `SKIPPED`), `parsed_upi`, `vpa_validation`, `brand_analysis`, `reputation`, `transaction_intelligence`, `latency_ms`, `analyzed_at`.
- **Errors:** `401`, `413`, `422`, `500`.

---

## 4. VPA Reputation & Threat Intelligence
| Method | Endpoint | Auth | Description | Responses |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/vpa-reputation/{vpa}` | Public | Redis-cached + Supabase VPA classification (`VERIFIED_SOURCE_RECORD`, `REPORTED_SCAM`, `SUSPICIOUS`, `UNKNOWN`) | `200`, `422` |
| `POST` | `/api/v1/vpa-reputation/report` | Public (`confirm_threat=true` requires `X-API-Key`) | Submit VPA report (rate-limited, duplicate-protected) | `201`, `403`, `409`, `422`, `429` |
| `GET` | `/api/v1/intelligence/check/{vpa}` | Public | PII-free VPA intelligence check | `200` |
| `GET` | `/api/v1/intelligence/stats` | Public | PII-free aggregated transaction & report stats | `200` |
| `GET` | `/api/v1/intelligence/shap/{tx_id}` | Public | Retrieve async SHAP top-3 attributions | `200`, `404` |
| `GET` | `/api/v1/intelligence/shap` | Public | List recent SHAP audit records | `200` |
| `GET` | `/api/v1/intelligence/mule-graph` | Public | Recent mule-hopping graph edges | `200` |
| `POST` | `/api/v1/intelligence/simulate-mule` | `X-API-Key` | Simulate rapid multi-hop dispersion in Redis | `200`, `401`, `422` |

---

## 5. Transaction Velocity & Money-Mule Detection
| Method | Endpoint | Auth | Description | Responses |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/transactions/record` | `X-API-Key` | Record `INBOUND`/`OUTBOUND` event in 60s/5m sliding windows | `201`, `401`, `422` |
| `GET` | `/api/v1/transactions/velocity/{vpa}` | `X-API-Key` | Retrieve sliding-window velocity features | `200`, `401`, `422` |
| `GET` | `/api/v1/transactions/mule-risk/{vpa}` | `X-API-Key` | Explainable behavioral mule-risk assessment | `200`, `401`, `422` |

---

## 6. Crowdsourced Scam Reporting & Moderation (`/api/v1/threat-intelligence` & `/api/v1/forum`)
| Method | Endpoint | Auth | Description | Responses |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/threat-intelligence/reports` | Public (rate-limited) | Submit pending scam report (`PHISHING`, `QR_SCAM`, `DIGITAL_ARREST`, etc.) | `201`, `409`, `422`, `429` |
| `POST` | `/api/v1/threat-intelligence/reports/{report_id}/vote` | Public (rate-limited) | Vote `SUSPICIOUS` or `LEGITIMATE` (no self-votes or duplicate votes) | `200`, `403`, `404`, `409`, `429` |
| `GET` | `/api/v1/threat-intelligence/moderation/pending` | Moderator `X-API-Key` | List reports awaiting moderation | `200`, `403`, `503` |
| `POST` | `/api/v1/threat-intelligence/moderation/{report_id}` | Moderator `X-API-Key` | `APPROVE` / `REJECT` / `NEEDS_REVIEW` with audit log & Redis sync | `200`, `403`, `404` |
| `GET` | `/api/v1/threat-intelligence/lookup/{vpa}` | Public | Lookup confirmed threat status | `200`, `422` |
| `GET` | `/api/v1/threat-intelligence/feed` | Public | Latest moderator-approved threat feed | `200` |
| `POST` / `GET` | `/api/v1/forum/reports` | `X-API-Key` on write | Community forum reports (UTRs masked) | `200`, `201`, `422`, `429` |

---

## 7. 1930 Cybercrime Incidents & Bank Nodal Dossiers
| Method | Endpoint | Auth | Description | Responses |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/incidents` | Bearer JWT / `X-API-Key` | Register incident with 12-digit UTR validation | `201`, `401`, `422`, `429` |
| `GET` | `/api/v1/incidents` | Bearer JWT / `X-API-Key` | Paginated incident history (`page`, `page_size`) | `200`, `401` |
| `GET` | `/api/v1/incidents/{incident_id}` | Owner JWT / Admin | Retrieve incident details | `200`, `401`, `403`, `404` |
| `PATCH` | `/api/v1/incidents/{incident_id}/status` | Owner JWT / Admin | Transition status with audit history | `200`, `401`, `403`, `404`, `409` |
| `POST` | `/api/v1/incidents/{incident_id}/evidence` | Owner JWT / Admin | Upload PNG/JPEG/PDF/TXT evidence (magic-byte + 5 MB validated) | `201`, `401`, `403`, `404`, `422` |
| `POST` | `/api/v1/incidents/{incident_id}/generate-dossier` | Owner JWT / Admin | Generate `CYBERCRIME_1930_DOSSIER` or `BANK_NODAL_LETTER` PDF | `201`, `401`, `403`, `404`, `409` |
| `GET` | `/api/v1/incidents/{incident_id}/dossiers/{dossier_id}/download` | Owner JWT / Admin | Download generated PDF dossier | `200`, `401`, `403`, `404` |

---

## 8. Device Intelligence & ML Feature Telemetry
| Method | Endpoint | Auth | Description | Responses |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/devices/register` | Bearer JWT | Register or update user's device | `201`, `401` |
| `GET` | `/api/v1/devices` | Bearer JWT | List user's active devices | `200`, `401` |
| `POST` | `/api/v1/telemetry/sim-change` | Trusted `X-API-Key` or matching JWT | Record verified SIM-change timestamp | `201`, `401`, `403` |
| `POST` | `/api/v1/telemetry/transaction` | Bearer JWT | Collect 12-feature vector & run ONNX if complete | `201`, `401`, `403`, `409`, `429` |
| `GET` | `/api/v1/telemetry/features/{transaction_id}` | Owner JWT | Retrieve collected 12-feature vector & provenance | `200`, `401`, `403`, `404` |
