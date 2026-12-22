# Supabase Structured Database Setup

This folder creates the structured PostgreSQL schema in Supabase and bulk-loads:
- [official_merchant_vpas.json](../app/data/official_merchant_vpas.json) → `brand_psp_handles` + `verified_merchants`
- [synthetic_upi_transactions.csv](../ml_training/data/synthetic_upi_transactions.csv) (100,000 rows, 20.25 MB) → `upi_transactions`

It also creates the ecosystem tables ready for the Web Portal, Mobile App, Chrome Extension, and Redis sync:
- `vpa_blacklist` (durable mirror of Redis `blacklist:vpa:<vpa>`)
- `scam_reports` & `report_votes`
- `complaints_1930` (with `JSONB` SHAP forensic evidence)
- `analysis_audit_logs` (live ONNX + async SHAP log)
- Analytical views: `v_scenario_summary` and `v_top_flagged_vpas`

Row Level Security (RLS) is enabled on all tables. Public `SELECT` is only allowed on non-sensitive reference/community tables (`brand_psp_handles`, `verified_merchants`, active `vpa_blacklist`, `scam_reports`).

## Upload Steps (Fastest — ~3–5 seconds for 100k rows)

1. **Install Postgres driver** (from `backend/`):
   ```powershell
   .\.venv\Scripts\python.exe -m pip install "psycopg[binary]>=3.1.0" python-dotenv
   ```
2. **Add your Supabase connection string:**
   - Copy `backend\.env.example` to `backend\.env`.
   - In Supabase Dashboard → **Connect** (or **Project Settings → Database**) → copy the **Session pooler** URI (`postgresql://postgres.<ref>:<password>@...pooler.supabase.com:5432/postgres`) into `DATABASE_URL`.
3. **Run schema + bulk upload + verification:**
   ```powershell
   cd c:\Users\Pranav\Desktop\ScamScanner\backend
   .\.venv\Scripts\python.exe -m database.upload_to_supabase
   ```

The script is **idempotent**: re-running it updates merchant rows and skips duplicate `tx_id` rows via a temporary staging table. Use `--truncate` if you want to wipe and reload `upi_transactions` from scratch.

## Alternative: Supabase SQL Editor + Table Editor UI
If you prefer the browser UI:
1. Paste [supabase_schema.sql](supabase_schema.sql) into **Supabase SQL Editor** and click **Run**.
2. Open **Table Editor → `upi_transactions` → Insert → Import data from CSV** and pick `synthetic_upi_transactions.csv`.
3. Then run the upload script with `--skip-schema` (or only load `official_merchant_vpas.json`).
