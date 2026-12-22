-- ============================================================================
-- ScamScanner / UPI Fraud Shield — Supabase (PostgreSQL) Structured Schema
-- ============================================================================
-- Run this in Supabase SQL Editor OR via `database/upload_to_supabase.py`.
-- Uses PostgreSQL best practices: strict types, CHECK constraints, indexes,
-- JSONB forensic fields, and Row Level Security (RLS) enabled on all tables.

-- 1. Official Brand PSP Handles (from official_merchant_vpas.json)
CREATE TABLE IF NOT EXISTS public.brand_psp_handles (
    id          BIGSERIAL PRIMARY KEY,
    brand_group TEXT NOT NULL,
    handle      TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (brand_group, handle)
);

-- 2. Verified Official & Representative Big-Brand Merchants
CREATE TABLE IF NOT EXISTS public.verified_merchants (
    vpa           TEXT PRIMARY KEY,
    brand         TEXT NOT NULL,
    payee_name    TEXT NOT NULL,
    mcc           VARCHAR(4) NOT NULL DEFAULT '5999',
    category      TEXT NOT NULL,
    avg_inr       NUMERIC(12, 2),
    mandate_rate  NUMERIC(4, 3) CHECK (mandate_rate IS NULL OR (mandate_rate >= 0 AND mandate_rate <= 1)),
    trust_level   TEXT NOT NULL CHECK (trust_level IN ('public_official', 'representative_merchant')),
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_verified_merchants_brand
    ON public.verified_merchants (brand);
CREATE INDEX IF NOT EXISTS idx_verified_merchants_category
    ON public.verified_merchants (category);

-- 3. Everyday UPI Transactions + ML Feature Store (100,000 rows from CSV)
CREATE TABLE IF NOT EXISTS public.upi_transactions (
    tx_id                       TEXT PRIMARY KEY,
    timestamp                   TIMESTAMPTZ NOT NULL,
    utr                         CHAR(12) NOT NULL,
    payer_vpa                   TEXT NOT NULL,
    receiver_vpa                TEXT NOT NULL,
    payee_name                  TEXT NOT NULL,
    mcc                         VARCHAR(4) NOT NULL DEFAULT '0000',
    category                    TEXT NOT NULL,
    upi_mode                    TEXT NOT NULL CHECK (upi_mode IN ('pay', 'collect', 'mandate')),
    intent_source               TEXT NOT NULL,
    -- Exact 12 ordered ML features (matches app/core/features.py)
    amount                      NUMERIC(12, 2) NOT NULL CHECK (amount >= 0),
    is_new_vpa                  SMALLINT NOT NULL CHECK (is_new_vpa IN (0, 1)),
    vpa_brand_similarity_score  REAL NOT NULL CHECK (vpa_brand_similarity_score >= 0 AND vpa_brand_similarity_score <= 1),
    is_collect_or_mandate       SMALLINT NOT NULL CHECK (is_collect_or_mandate IN (0, 1)),
    intent_source_risk          REAL NOT NULL CHECK (intent_source_risk >= 0 AND intent_source_risk <= 1),
    txns_last_60s               INTEGER NOT NULL CHECK (txns_last_60s >= 0),
    unique_receivers_60s        INTEGER NOT NULL CHECK (unique_receivers_60s >= 0),
    passthrough_delta_sec       REAL NOT NULL CHECK (passthrough_delta_sec >= 0),
    is_odd_hour                 SMALLINT NOT NULL CHECK (is_odd_hour IN (0, 1)),
    sim_changed_24h             SMALLINT NOT NULL CHECK (sim_changed_24h IN (0, 1)),
    is_new_device               SMALLINT NOT NULL CHECK (is_new_device IN (0, 1)),
    is_verified_merchant        SMALLINT NOT NULL CHECK (is_verified_merchant IN (0, 1)),
    -- Ground-truth labels
    label                       SMALLINT NOT NULL CHECK (label IN (0, 1)),
    scenario                    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_upi_txns_timestamp_desc
    ON public.upi_transactions (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_upi_txns_receiver_vpa
    ON public.upi_transactions (receiver_vpa);
CREATE INDEX IF NOT EXISTS idx_upi_txns_payer_vpa
    ON public.upi_transactions (payer_vpa);
CREATE INDEX IF NOT EXISTS idx_upi_txns_utr
    ON public.upi_transactions (utr);
CREATE INDEX IF NOT EXISTS idx_upi_txns_label_scenario
    ON public.upi_transactions (label, scenario);
CREATE INDEX IF NOT EXISTS idx_upi_txns_category
    ON public.upi_transactions (category);

-- 4. Durable VPA Blocklist (mirrors Redis `blacklist:vpa:<vpa>`)
CREATE TABLE IF NOT EXISTS public.vpa_blacklist (
    vpa           TEXT PRIMARY KEY,
    reason        TEXT NOT NULL,
    source        TEXT NOT NULL DEFAULT 'forum_community'
                  CHECK (source IN ('forum_community', 'ml_high_confidence', 'mule_freeze', 'admin')),
    severity      TEXT NOT NULL DEFAULT 'HIGH' CHECK (severity IN ('MEDIUM', 'HIGH', 'CRITICAL')),
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Crowdsourced Scam Forum Reports
CREATE TABLE IF NOT EXISTS public.scam_reports (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    vpa             TEXT NOT NULL,
    qr_hash         TEXT,
    scam_category   TEXT NOT NULL,
    description     TEXT NOT NULL,
    reported_amount NUMERIC(12, 2),
    utr             CHAR(12),
    reporter_handle TEXT DEFAULT 'anonymous',
    upvotes         INTEGER NOT NULL DEFAULT 0 CHECK (upvotes >= 0),
    is_verified     BOOLEAN NOT NULL DEFAULT FALSE,
    ml_risk_score   REAL CHECK (ml_risk_score IS NULL OR (ml_risk_score >= 0 AND ml_risk_score <= 1)),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scam_reports_vpa
    ON public.scam_reports (vpa);
CREATE INDEX IF NOT EXISTS idx_scam_reports_category
    ON public.scam_reports (scam_category);
CREATE INDEX IF NOT EXISTS idx_scam_reports_created_desc
    ON public.scam_reports (created_at DESC);

-- 6. Forum Upvotes (prevents double-voting by same device/user)
CREATE TABLE IF NOT EXISTS public.report_votes (
    report_id   UUID NOT NULL REFERENCES public.scam_reports (id) ON DELETE CASCADE,
    voter_id    TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (report_id, voter_id)
);

-- 7. 1930 / I4C Cybercrime & Bank Nodal Lien Dossiers
CREATE TABLE IF NOT EXISTS public.complaints_1930 (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    utr              CHAR(12) NOT NULL,
    receiver_vpa     TEXT NOT NULL,
    amount           NUMERIC(12, 2) NOT NULL CHECK (amount > 0),
    tx_timestamp     TIMESTAMPTZ NOT NULL,
    victim_name      TEXT,
    victim_contact   TEXT,
    bank_name        TEXT,
    scam_category    TEXT NOT NULL,
    risk_score       REAL,
    shap_evidence    JSONB NOT NULL DEFAULT '[]'::jsonb,
    dossier_status   TEXT NOT NULL DEFAULT 'DRAFT'
                     CHECK (dossier_status IN ('DRAFT', 'GENERATED', 'SUBMITTED')),
    pdf_path         TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_complaints_1930_utr
    ON public.complaints_1930 (utr);
CREATE INDEX IF NOT EXISTS idx_complaints_1930_receiver_vpa
    ON public.complaints_1930 (receiver_vpa);

-- 8. Live Analysis & Async SHAP Audit Log (powers /intel showcase + retraining)
CREATE TABLE IF NOT EXISTS public.analysis_audit_logs (
    tx_id            TEXT PRIMARY KEY,
    timestamp_utc    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    receiver_vpa     TEXT,
    intent_source    TEXT,
    risk_score       REAL NOT NULL CHECK (risk_score >= 0 AND risk_score <= 1),
    tier             TEXT NOT NULL CHECK (tier IN ('LOW', 'MEDIUM', 'HIGH')),
    action           TEXT NOT NULL,
    inference_ms     REAL NOT NULL CHECK (inference_ms >= 0),
    features         JSONB NOT NULL DEFAULT '{}'::jsonb,
    shap_top_reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
    shap_summary     TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_ts_desc
    ON public.analysis_audit_logs (timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_tier
    ON public.analysis_audit_logs (tier);

-- ============================================================================
-- Helpful Analytical Views (for Supabase Dashboard / Web Portal / Showcase)
-- ============================================================================
CREATE OR REPLACE VIEW public.v_scenario_summary AS
SELECT
    scenario,
    COUNT(*) AS txn_count,
    ROUND(AVG(amount), 2) AS avg_amount_inr,
    ROUND(AVG(vpa_brand_similarity_score)::numeric, 3) AS avg_brand_sim,
    SUM(label) AS fraud_count,
    ROUND(100.0 * AVG(label), 2) AS fraud_pct
FROM public.upi_transactions
GROUP BY scenario
ORDER BY txn_count DESC;

CREATE OR REPLACE VIEW public.v_top_flagged_vpas AS
SELECT
    receiver_vpa,
    MAX(payee_name) AS sample_payee_name,
    MAX(category) AS category,
    COUNT(*) AS fraud_txn_count,
    ROUND(SUM(amount), 2) AS total_amount_inr
FROM public.upi_transactions
WHERE label = 1
GROUP BY receiver_vpa
ORDER BY fraud_txn_count DESC;

-- ============================================================================
-- Row Level Security (RLS)
-- ============================================================================
ALTER TABLE public.brand_psp_handles     ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.verified_merchants    ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.upi_transactions      ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.vpa_blacklist         ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scam_reports          ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.report_votes          ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.complaints_1930       ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.analysis_audit_logs   ENABLE ROW LEVEL SECURITY;

-- Public read-only access for non-sensitive community & merchant reference tables.
-- All writes & sensitive tables (upi_transactions, complaints_1930, audit logs)
-- remain restricted to backend `service_role`.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'brand_psp_handles' AND policyname = 'public_read_brand_psp_handles') THEN
        CREATE POLICY public_read_brand_psp_handles ON public.brand_psp_handles FOR SELECT USING (TRUE);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'verified_merchants' AND policyname = 'public_read_verified_merchants') THEN
        CREATE POLICY public_read_verified_merchants ON public.verified_merchants FOR SELECT USING (TRUE);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'vpa_blacklist' AND policyname = 'public_read_active_blacklist') THEN
        CREATE POLICY public_read_active_blacklist ON public.vpa_blacklist FOR SELECT USING (is_active = TRUE);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'scam_reports' AND policyname = 'public_read_scam_reports') THEN
        CREATE POLICY public_read_scam_reports ON public.scam_reports FOR SELECT USING (TRUE);
    END IF;
END $$;
