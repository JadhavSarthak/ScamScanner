# ML Feature Compatibility Report

**Model:** `upi_fraud_lightgbm_onnx` (`backend/ml/models/upi_fraud_model.onnx`)
**Input Tensor:** `float_input`, shape `[None, 12]`, dtype `float32`
**Output Tensors:** `label` (`int64`), `probabilities` (`float32`, shape `[None, 2]`)

## 12-Feature Mapping Against Existing Backend Modules

| # | ML Feature | Expected Range | Backend Source | Compatibility Status | Transformation / Policy Required |
|---|------------|---------------|----------------|----------------------|----------------------------------|
| 0 | `amount` | `float` (`0–500000`) | `upi_parser.py` (`fields.am`) or request `amount` | **Available** | Clamp/validate `>= 0`; require explicit amount if omitted in URI. |
| 1 | `is_new_vpa` | `0` or `1` | Transaction history (not yet tracked per payer) | **Requires History** | Must come from payer-to-payee history table or explicit client signal; do **not** silently substitute `0`. |
| 2 | `vpa_brand_similarity_score` | `float` `[0.0, 1.0]` | `brand_detector.py` (`similarity_score` `[0.0, 100.0]`) | **Needs Scaling** | Divide `brand_detector.similarity_score` by `100.0`. |
| 3 | `is_collect_or_mandate` | `0` or `1` | `upi_parser.py` (`intent_type` in `COLLECT`, `MANDATE`) | **Available** | `1.0` if `intent_type in ("COLLECT", "MANDATE")` else `0.0`. |
| 4 | `intent_source_risk` | `float` `[0.0, 1.0]` | `fraud_firewall.py` (`intent_source`) | **Needs Mapping** | Map `intent_source` string via ML `INTENT_SOURCE_RISK_MAP` (`whatsapp=0.88`, `sms=0.75`, `browser=0.45`, `in_app_camera=0.05`). |
| 5 | `txns_last_60s` | `int >= 0` | `transaction_velocity.py` (`txns_last_60s`) | **Available** | Direct read from `VelocityFeatures.txns_last_60s`. |
| 6 | `unique_receivers_60s` | `int >= 0` | `transaction_velocity.py` (`unique_receivers_60s`) | **Available** | Direct read from `VelocityFeatures.unique_receivers_60s`. |
| 7 | `passthrough_delta_sec` | `float` `[0.0, 3600.0]` | `transaction_velocity.py` (`inbound_to_outbound_delta_sec`) | **Needs Sentinel** | Use `inbound_to_outbound_delta_sec` when present; explicit ML sentinel `3600.0` when no recent inbound credit exists. |
| 8 | `is_odd_hour` | `0` or `1` | Transaction timestamp / client local clock | **Client/Timestamp** | Derive from IST hour (`0 <= hour < 5`) or explicit client demo flag. |
| 9 | `sim_changed_24h` | `0` or `1` | Mobile client telemetry | **Client Input Required** | Must be supplied by mobile client; do **not** silently default to `0` if telemetry is absent without flagging degraded confidence. |
| 10 | `is_new_device` | `0` or `1` | Mobile client telemetry | **Client Input Required** | Must be supplied by mobile client; do **not** silently default to `0` if telemetry is absent without flagging degraded confidence. |
| 11 | `is_verified_merchant` | `0` or `1` | `vpa_reputation_engine.py` + `merchant_registry` (`source_verified`) | **Needs Policy Alignment** | `1.0` ONLY when `merchant_registry.source_verified=True` (never from `mc` or `sign` query params alone). |
