"""Bulk-load structured merchant registry & 100k UPI transactions into Supabase.

Uses PostgreSQL `COPY FROM STDIN` (via psycopg v3) so 100,000 rows upload in a few
seconds instead of slow row-by-row HTTP calls. Safe to re-run (idempotent upsert
for merchants/handles; staging table + ON CONFLICT DO NOTHING for transactions).

Usage (from backend/):
    set DATABASE_URL=postgresql://postgres.<ref>:<password>@aws-0-<region>.pooler.supabase.com:5432/postgres
    .\\.venv\\Scripts\\python.exe -m database.upload_to_supabase
"""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

from dotenv import load_dotenv
import psycopg

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parent / "supabase_schema.sql"
DEFAULT_MERCHANTS_PATH = ROOT_DIR / "app" / "data" / "official_merchant_vpas.json"
DEFAULT_CSV_PATH = ROOT_DIR / "ml_training" / "data" / "synthetic_upi_transactions.csv"

CSV_COLUMNS = (
    "tx_id",
    "timestamp",
    "utr",
    "payer_vpa",
    "receiver_vpa",
    "payee_name",
    "mcc",
    "category",
    "upi_mode",
    "intent_source",
    "amount",
    "is_new_vpa",
    "vpa_brand_similarity_score",
    "is_collect_or_mandate",
    "intent_source_risk",
    "txns_last_60s",
    "unique_receivers_60s",
    "passthrough_delta_sec",
    "is_odd_hour",
    "sim_changed_24h",
    "is_new_device",
    "is_verified_merchant",
    "label",
    "scenario",
)


def _ensure_ssl_url(db_url: str) -> str:
    if "supabase.co" in db_url or "supabase.com" in db_url:
        if "sslmode=" not in db_url:
            sep = "&" if "?" in db_url else "?"
            return f"{db_url}{sep}sslmode=require"
    return db_url


def apply_schema(conn: psycopg.Connection, schema_path: Path) -> None:
    sql = schema_path.read_text(encoding="utf-8")
    with conn.cursor() as cur:
        cur.execute(sql)
    conn.commit()
    print(f"[1/3] Applied schema from {schema_path.name}")


def load_merchant_registry(conn: psycopg.Connection, merchants_path: Path) -> None:
    payload = json.loads(merchants_path.read_text(encoding="utf-8"))

    handle_rows = [
        (brand_group, handle)
        for brand_group, handles in payload.get("official_brand_psp_handles", {}).items()
        for handle in handles
    ]

    merchant_rows = []
    for item in payload.get("verified_public_official_vpas", []):
        merchant_rows.append(
            (
                item["vpa"],
                item["brand"],
                item["payee_name"],
                str(item.get("mcc", "8398")),
                item["category"],
                None,
                None,
                "public_official",
            )
        )
    for item in payload.get("representative_brand_merchants", []):
        merchant_rows.append(
            (
                item["vpa"],
                item["brand"],
                item["payee_name"],
                str(item.get("mcc", "5999")),
                item["category"],
                item.get("avg_inr"),
                item.get("mandate_rate"),
                "representative_merchant",
            )
        )

    with conn.cursor() as cur:
        cur.executemany(
            """
            INSERT INTO public.brand_psp_handles (brand_group, handle)
            VALUES (%s, %s)
            ON CONFLICT (brand_group, handle) DO NOTHING
            """,
            handle_rows,
        )
        cur.executemany(
            """
            INSERT INTO public.verified_merchants
                (vpa, brand, payee_name, mcc, category, avg_inr, mandate_rate, trust_level)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (vpa) DO UPDATE SET
                brand = EXCLUDED.brand,
                payee_name = EXCLUDED.payee_name,
                mcc = EXCLUDED.mcc,
                category = EXCLUDED.category,
                avg_inr = EXCLUDED.avg_inr,
                mandate_rate = EXCLUDED.mandate_rate,
                trust_level = EXCLUDED.trust_level
            """,
            merchant_rows,
        )
    conn.commit()
    print(
        f"[2/3] Loaded {len(handle_rows)} PSP handles and "
        f"{len(merchant_rows)} verified/representative brand merchants."
    )


def load_transactions_csv(
    conn: psycopg.Connection,
    csv_path: Path,
    *,
    truncate: bool = False,
) -> None:
    t0 = time.perf_counter()
    cols_sql = ", ".join(CSV_COLUMNS)

    with conn.cursor() as cur:
        if truncate:
            cur.execute("TRUNCATE TABLE public.upi_transactions")
            copy_sql = f"COPY public.upi_transactions ({cols_sql}) FROM STDIN WITH (FORMAT CSV, HEADER TRUE)"
            with csv_path.open("r", encoding="utf-8") as f:
                with cur.copy(copy_sql) as copy:
                    while chunk := f.read(1024 * 1024):
                        copy.write(chunk)
        else:
            # Stage into a TEMP table so re-runs safely skip duplicate tx_id rows
            cur.execute(
                """
                CREATE TEMP TABLE _upi_txns_stage (LIKE public.upi_transactions INCLUDING DEFAULTS)
                ON COMMIT DROP
                """
            )
            copy_sql = f"COPY _upi_txns_stage ({cols_sql}) FROM STDIN WITH (FORMAT CSV, HEADER TRUE)"
            with csv_path.open("r", encoding="utf-8") as f:
                with cur.copy(copy_sql) as copy:
                    while chunk := f.read(1024 * 1024):
                        copy.write(chunk)
            cur.execute(
                f"""
                INSERT INTO public.upi_transactions ({cols_sql})
                SELECT {cols_sql} FROM _upi_txns_stage
                ON CONFLICT (tx_id) DO NOTHING
                """
            )
    conn.commit()
    elapsed = time.perf_counter() - t0
    print(f"[3/3] Uploaded {csv_path.name} in {elapsed:.2f}s (truncate={truncate}).")


def verify_counts(conn: psycopg.Connection) -> None:
    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM public.brand_psp_handles")
        handles = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*), COUNT(*) FILTER (WHERE trust_level = 'public_official') FROM public.verified_merchants")
        merchants, official = cur.fetchone()
        cur.execute("SELECT COUNT(*), SUM(label), ROUND(100.0 * AVG(label), 2) FROM public.upi_transactions")
        txns, fraud, fraud_pct = cur.fetchone()

    print("\n=== Supabase Verification ===")
    print(f"  brand_psp_handles  : {handles:,}")
    print(f"  verified_merchants : {merchants:,} ({official:,} public_official)")
    print(f"  upi_transactions   : {txns:,} ({fraud:,} fraud / {fraud_pct}%)")


def main() -> None:
    load_dotenv(ROOT_DIR / ".env")

    parser = argparse.ArgumentParser(description="Upload structured ScamScanner data to Supabase.")
    parser.add_argument(
        "--database-url",
        default=os.getenv("DATABASE_URL") or os.getenv("SUPABASE_DB_URL"),
        help="Supabase PostgreSQL connection URI (or set DATABASE_URL in backend/.env).",
    )
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA_PATH)
    parser.add_argument("--merchants", type=Path, default=DEFAULT_MERCHANTS_PATH)
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV_PATH)
    parser.add_argument("--skip-schema", action="store_true")
    parser.add_argument("--truncate", action="store_true", help="Truncate upi_transactions before COPY.")
    args = parser.parse_args()

    if not args.database_url:
        raise SystemExit(
            "Missing DATABASE_URL. Copy backend/.env.example to backend/.env and "
            "paste your Supabase Postgres connection string (or pass --database-url)."
        )

    db_url = _ensure_ssl_url(args.database_url)
    # prepare_threshold=None ensures compatibility with Supabase Transaction Pooler (PgBouncer)
    with psycopg.connect(db_url, prepare_threshold=None) as conn:
        if not args.skip_schema:
            apply_schema(conn, args.schema)
        load_merchant_registry(conn, args.merchants)
        load_transactions_csv(conn, args.csv, truncate=args.truncate)
        verify_counts(conn)


if __name__ == "__main__":
    main()
