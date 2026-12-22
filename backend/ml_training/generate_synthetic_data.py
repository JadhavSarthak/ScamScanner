"""Generate a realistic 100,000-row everyday Indian UPI transaction dataset.

Combines authentic-looking everyday UPI metadata (`tx_id`, `timestamp`, `utr`,
`payer_vpa`, `receiver_vpa`, `payee_name`, `upi_mode`, `mcc`, `category`,
`intent_source`) with the exact 12 numeric ML features in `FEATURE_NAMES`.

`vpa_brand_similarity_score` is computed through the real `BrandSimilarityScorer`
(cached by unique VPA for speed) so there is zero train/serve skew.

Usage:
    python -m ml_training.generate_synthetic_data --n-samples 100000 --seed 42
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from app.core.features import (
    BrandSimilarityScorer,
    DEFAULT_PASSTHROUGH_DELTA_SEC,
    FEATURE_NAMES,
    MAX_AMOUNT_INR,
    resolve_intent_source_risk,
)

DEFAULT_OUTPUT_PATH = Path(__file__).resolve().parent / "data" / "synthetic_upi_transactions.csv"
MERCHANT_REGISTRY_PATH = (
    Path(__file__).resolve().parent.parent / "app" / "data" / "official_merchant_vpas.json"
)

FIRST_NAMES = [
    "aarav", "rohit", "priya", "ananya", "vikram", "sneha", "karthik", "pooja",
    "rahul", "neha", "arjun", "divya", "siddharth", "meera", "amit", "kavya",
    "nikhil", "shreya", "varun", "ishita", "pranav", "riya", "aditya", "tanvi",
    "suresh", "lakshmi", "rajesh", "sunita", "manoj", "deepa", "ramesh", "anita",
    "harish", "swati", "kiran", "naveen", "payal", "gaurav", "bhavna", "mayank",
    "arvind", "nisha", "sanjay", "komal", "yash", "shruti", "abhishek", "radhika",
    "rohan", "sakshi", "tushar", "pallavi", "vivek", "anjali", "mohit", "preeti",
    "harsh", "aditi", "sachin", "rekha",
]

LAST_NAMES = [
    "sharma", "verma", "patel", "nair", "iyer", "reddy", "gupta", "mehta",
    "singh", "kumar", "joshi", "kulkarni", "desai", "rao", "pillai", "menon",
    "banerjee", "chatterjee", "das", "bose", "malhotra", "kapoor", "chopra", "bhat",
    "shetty", "hegde", "goyal", "agarwal", "bansal", "jain", "shah", "trivedi",
    "pandey", "mishra", "tiwari", "yadav", "thakur", "chauhan", "khan", "siddiqui",
]

PERSONAL_HANDLES = [
    "@okhdfcbank", "@okicici", "@okaxis", "@oksbi", "@ybl", "@ibl", "@axl",
    "@paytm", "@pthdfc", "@ptaxis", "@ptsbi", "@apl", "@fkaxis",
]

LOCAL_SHOPS = [
    ("sharma.kirana", "Sharma General Store", "5411", "kirana_local", 240),
    ("gupta.dairy", "Gupta Milk Dairy", "5451", "kirana_local", 110),
    ("chai.point.ravi", "Ravi Tea Stall", "5814", "kirana_local", 35),
    ("laxmi.medicals", "Laxmi Medical Store", "5912", "pharmacy_health", 320),
    ("sai.fruits", "Sai Fresh Fruits & Veg", "5499", "groceries", 180),
    ("balaji.bakery", "Balaji Bakery", "5462", "food_delivery", 160),
    ("kumar.auto", "Kumar Auto Rickshaw", "4121", "cab_transport", 85),
    ("patel.hardware", "Patel Hardware & Tools", "5251", "retail_local", 650),
    ("annapurna.tiffin", "Annapurna Tiffin Center", "5812", "food_delivery", 130),
    ("metro.xerox", "Metro Print & Xerox", "7338", "retail_local", 60),
    ("ganesh.flowers", "Ganesh Flower Shop", "5992", "retail_local", 120),
    ("om.laundry", "Om Dry Cleaners", "7211", "services_local", 280),
    ("sri.mobile.repair", "Sri Mobile Care", "7629", "services_local", 750),
    ("krishna.sweets", "Krishna Sweets & Snacks", "5441", "food_delivery", 260),
    ("national.saloon", "National Hair Salon", "7230", "services_local", 220),
    ("city.carwash", "City Foam Car Wash", "7542", "services_local", 450),
]

HOMOGLYPH_SCAMS = [
    ("besc0m.bill@okaxis", "BESCOM Electricity Board"),
    ("b\u0435s\u0441\u043em.pay@ybl", "BESCOM Bill Desk"),          # Cyrillic е, с, о
    ("bescom.disconnect@paytm", "BESCOM Urgent Notice"),
    ("tatap0wer.urgent@ybl", "Tata Power Bill Support"),
    ("msedcl.billpay@okicici", "MSEDCL Mahavitaran"),
    ("bses.helpdesk@axl", "BSES Rajdhani Update"),
    ("amazonrefund.help@ybl", "Amazon Refund Dept"),
    ("аmаzоn.cashback@okaxis", "Amazon Pay Cashback"),             # Cyrillic а, о
    ("flipkart.refund24@ibl", "Flipkart Support Team"),
    ("hdfcbank.kyc1@paytm", "HDFC Bank KYC Desk"),
    ("sb1.yono.update@axl", "SBI YONO Verification"),
    ("icicibank.unblock@oksbi", "ICICI Card Support"),
    ("paytm.cashb4ck@ybl", "Paytm Cashback Desk"),
    ("irctc.refunds@okicici", "IRCTC Ticket Refund"),
    ("airtel.kyc5g@ibl", "Airtel SIM KYC"),
    ("jio.reward.claim@paytm", "Jio Anniversary Reward"),
    ("lic.policy.bonus@okaxis", "LIC Bonus Claim"),
    ("indane.gas.kyc@ybl", "Indane Gas Update"),
    ("fastag.blocked@oksbi", "NHAI FASTag Helpdesk"),
    ("delhivery.redeliv@paytm", "Delhivery Parcel Fee"),
    ("bluedart.customs@okicici", "BlueDart Clearance"),
]

MANDATE_SCAMS = [
    ("claim.reward99@ybl", "Instant Cashback Claim"),
    ("olx.buyer.advance@okaxis", "OLX Buyer Token"),
    ("refund.desk24x7@paytm", "Customer Refund Desk"),
    ("cashback.verify@oksbi", "Verify To Receive ₹1999"),
    ("vip.task.payout@ibl", "Telegram Task Bonus"),
    ("lottery.winner88@axl", "Lucky Draw Prize Claim"),
    ("army.soldier.olx@ybl", "QR Scan Receive Payment"),
    ("parttime.job.fee@paytm", "Work From Home Deposit"),
    ("loan.approval.fee@okicici", "Instant Loan Processing"),
    ("creditcard.limit@okaxis", "Card Limit Upgrade Desk"),
]

DIGITAL_ARREST_SCAMS = [
    ("cbi.clearance.desk@ybl", "CBI Officer Verification"),
    ("cybercell.notice@okaxis", "Cyber Crime Clearance"),
    ("customs.fine.pay@paytm", "Mumbai Customs Clearance"),
    ("ed.verification@axl", "Enforcement Directorate"),
    ("mumbaipolice.fine@okicici", "Mumbai Police Cyber Desk"),
    ("delhipolice.challan@oksbi", "Delhi Police Settlement"),
    ("fedex.parcel.hold@ibl", "FedEx Narcotics Hold"),
    ("rbi.audit.escrow@ybl", "RBI Safe Escrow Account"),
    ("supreme.court.bail@paytm", "Court Settlement Account"),
    ("trai.sim.block@okaxis", "TRAI Telecom Clearance"),
]

STEALTH_SCAMS = [
    ("quick.support4@okaxis", "Quick Help Desk"),
    ("rent.hold21@ybl", "Flat Booking Token"),
    ("deposit.verify@paytm", "Security Deposit Hold"),
    ("booking.confirm9@okicici", "Instant Booking Confirm"),
    ("seller.escrow12@oksbi", "Verified Seller Hold"),
    ("courier.hold8@ibl", "Parcel Release Fee"),
]

MULE_PREFIXES = ["mule.h", "fastpay.n", "pool.xfer", "drop.acc", "relay.p", "cashout.m"]


def _load_merchants() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    payload = json.loads(MERCHANT_REGISTRY_PATH.read_text(encoding="utf-8"))
    official = payload.get("verified_public_official_vpas", [])
    brands = payload.get("representative_brand_merchants", [])
    return official, brands


def _clip_amount(arr: np.ndarray) -> np.ndarray:
    return np.round(np.clip(arr, 1.0, MAX_AMOUNT_INR), 2)


def _sample_person_vpa(rng: np.random.Generator, count: int) -> tuple[list[str], list[str]]:
    firsts = rng.choice(FIRST_NAMES, size=count)
    lasts = rng.choice(LAST_NAMES, size=count)
    seps = rng.choice([".", "", "_"], size=count, p=[0.62, 0.30, 0.08])
    nums = rng.choice(["", "", "", "92", "95", "98", "01", "07", "24", "88"], size=count)
    handles = rng.choice(PERSONAL_HANDLES, size=count)
    vpas = [f"{f}{s}{l}{n}{h}" for f, s, l, n, h in zip(firsts, seps, lasts, nums, handles)]
    names = [f"{f.title()} {l.title()}" for f, l in zip(firsts, lasts)]
    return vpas, names


def _sample_timestamps(rng: np.random.Generator, is_odd_hour: np.ndarray) -> list[str]:
    """Generate realistic IST timestamps over the past 30 days matching `is_odd_hour`."""
    n = len(is_odd_hour)
    base = datetime(2026, 12, 22, 0, 0, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    days_ago = rng.integers(0, 30, size=n)
    day_hours = rng.choice(
        np.arange(5, 24),
        size=n,
        p=[
            0.01, 0.01, 0.02, 0.04, 0.06, 0.07, 0.06, 0.07, 0.08,
            0.06, 0.05, 0.06, 0.07, 0.08, 0.09, 0.07, 0.05, 0.03, 0.02,
        ],
    )
    odd_hours = rng.integers(0, 5, size=n)
    hours = np.where(is_odd_hour == 1, odd_hours, day_hours)
    mins = rng.integers(0, 60, size=n)
    secs = rng.integers(0, 60, size=n)
    return [
        (base - timedelta(days=int(d)) + timedelta(hours=int(h), minutes=int(m), seconds=int(s))).isoformat()
        for d, h, m, s in zip(days_ago, hours, mins, secs)
    ]


def _sample_utrs(rng: np.random.Generator, n: int) -> list[str]:
    prefixes = rng.integers(630000, 636999, size=n)
    suffixes = rng.integers(100000, 999999, size=n)
    return [f"{p}{s}" for p, s in zip(prefixes, suffixes)]


def _build_scenario(
    name: str,
    label: int,
    n: int,
    rng: np.random.Generator,
    official_vpas: list[dict[str, Any]],
    brand_merchants: list[dict[str, Any]],
) -> dict[str, Any]:
    payer_vpas, _ = _sample_person_vpa(rng, n)

    if name == "normal_p2p":
        is_shop = rng.random(n) < 0.34
        recv_p2p, name_p2p = _sample_person_vpa(rng, n)
        shop_idx = rng.integers(0, len(LOCAL_SHOPS), size=n)
        receiver_vpa = []
        payee_name = []
        mcc = []
        category = []
        amounts = np.empty(n, dtype=np.float64)
        for i in range(n):
            if is_shop[i]:
                handle, shop_name, shop_mcc, shop_cat, avg_amt = LOCAL_SHOPS[int(shop_idx[i])]
                psp = rng.choice(["@ybl", "@okaxis", "@paytm", "@oksbi", "@ibl"])
                receiver_vpa.append(f"{handle}{psp}")
                payee_name.append(shop_name)
                mcc.append(shop_mcc)
                category.append(shop_cat)
                amounts[i] = rng.lognormal(mean=np.log(avg_amt), sigma=0.65)
            else:
                receiver_vpa.append(recv_p2p[i])
                payee_name.append(name_p2p[i])
                mcc.append("0000")
                category.append("p2p_family")
                amounts[i] = rng.lognormal(mean=6.8, sigma=1.05)

        txns = rng.choice([0, 1, 2, 3], size=n, p=[0.62, 0.25, 0.10, 0.03])
        uniq = np.minimum(txns, rng.choice([0, 1, 2], size=n, p=[0.65, 0.30, 0.05]))
        is_collect = rng.binomial(1, 0.04, size=n)
        intent_src = rng.choice(
            ["in_app_camera", "direct_paste", "verified_merchant_app"],
            size=n,
            p=[0.74, 0.20, 0.06],
        )
        return {
            "payer_vpa": payer_vpas,
            "receiver_vpa": receiver_vpa,
            "payee_name": payee_name,
            "mcc": mcc,
            "category": category,
            "upi_mode": np.where(is_collect == 1, "collect", "pay"),
            "intent_source": intent_src,
            "amount": _clip_amount(amounts),
            "is_new_vpa": rng.binomial(1, 0.18, size=n),
            "is_collect_or_mandate": is_collect,
            "intent_source_risk": np.clip(rng.normal(0.14, 0.10, size=n), 0.02, 0.55),
            "txns_last_60s": txns,
            "unique_receivers_60s": uniq,
            "passthrough_delta_sec": np.where(rng.random(n) < 0.08, rng.uniform(180, 2400, n), DEFAULT_PASSTHROUGH_DELTA_SEC),
            "is_odd_hour": rng.binomial(1, 0.06, size=n),
            "sim_changed_24h": rng.binomial(1, 0.008, size=n),
            "is_new_device": rng.binomial(1, 0.04, size=n),
            "is_verified_merchant": np.zeros(n, dtype=int),
            "label": np.full(n, label, dtype=int),
            "scenario": [name] * n,
        }

    if name == "verified_merchant":
        # Include ~5% verified public official government/charity VPAs (PM CARES, PMNRF, CMRF)
        use_official = rng.random(n) < 0.05
        b_idx = rng.integers(0, len(brand_merchants), size=n)
        o_idx = rng.integers(0, len(official_vpas), size=n)
        receiver_vpa = []
        payee_name = []
        mcc = []
        category = []
        amounts = np.empty(n, dtype=np.float64)
        is_collect = np.zeros(n, dtype=int)
        upi_mode = []
        for i in range(n):
            if use_official[i]:
                m = official_vpas[int(o_idx[i])]
                avg_amt = 1500
                mandate_rate = 0.0
            else:
                m = brand_merchants[int(b_idx[i])]
                avg_amt = m.get("avg_inr", 750)
                mandate_rate = m.get("mandate_rate", 0.08)
            receiver_vpa.append(m["vpa"])
            payee_name.append(m["payee_name"])
            mcc.append(m["mcc"])
            category.append(m["category"])
            amounts[i] = rng.lognormal(mean=np.log(avg_amt), sigma=0.55)
            if rng.random() < mandate_rate:
                is_collect[i] = 1
                upi_mode.append("mandate")
            else:
                upi_mode.append("pay")

        txns = rng.choice([0, 1, 2, 3], size=n, p=[0.68, 0.22, 0.08, 0.02])
        uniq = np.minimum(txns, rng.choice([0, 1, 2], size=n, p=[0.68, 0.27, 0.05]))
        intent_src = rng.choice(
            ["verified_merchant_app", "in_app_camera", "com.android.chrome"],
            size=n,
            p=[0.68, 0.22, 0.10],
        )
        return {
            "payer_vpa": payer_vpas,
            "receiver_vpa": receiver_vpa,
            "payee_name": payee_name,
            "mcc": mcc,
            "category": category,
            "upi_mode": upi_mode,
            "intent_source": intent_src,
            "amount": _clip_amount(amounts),
            "is_new_vpa": rng.binomial(1, 0.25, size=n),
            "is_collect_or_mandate": is_collect,
            "intent_source_risk": np.clip(rng.normal(0.16, 0.13, size=n), 0.02, 0.65),
            "txns_last_60s": txns,
            "unique_receivers_60s": uniq,
            "passthrough_delta_sec": np.full(n, DEFAULT_PASSTHROUGH_DELTA_SEC),
            "is_odd_hour": rng.binomial(1, 0.09, size=n),
            "sim_changed_24h": rng.binomial(1, 0.006, size=n),
            "is_new_device": rng.binomial(1, 0.05, size=n),
            "is_verified_merchant": np.ones(n, dtype=int),
            "label": np.full(n, label, dtype=int),
            "scenario": [name] * n,
        }

    if name == "legit_chat_or_browser":
        recv_p2p, name_p2p = _sample_person_vpa(rng, n)
        txns = rng.choice([0, 1, 2], size=n, p=[0.72, 0.22, 0.06])
        uniq = np.minimum(txns, rng.choice([0, 1], size=n, p=[0.72, 0.28]))
        is_collect = rng.binomial(1, 0.04, size=n)
        intent_src = rng.choice(
            ["com.whatsapp", "com.android.chrome", "com.google.android.apps.messaging", "com.google.android.gm"],
            size=n,
            p=[0.42, 0.34, 0.14, 0.10],
        )
        intent_risk = np.asarray([resolve_intent_source_risk(s) for s in intent_src], dtype=np.float64)
        intent_risk = np.clip(intent_risk + rng.normal(0.0, 0.06, size=n), 0.35, 0.95)
        is_ver = rng.binomial(1, 0.25, size=n)
        b_idx = rng.integers(0, len(brand_merchants), size=n)
        receiver_vpa = []
        payee_name = []
        mcc = []
        category = []
        for i in range(n):
            if is_ver[i]:
                m = brand_merchants[int(b_idx[i])]
                receiver_vpa.append(m["vpa"])
                payee_name.append(m["payee_name"])
                mcc.append(m["mcc"])
                category.append(m["category"])
            else:
                receiver_vpa.append(recv_p2p[i])
                payee_name.append(name_p2p[i])
                mcc.append("0000")
                category.append("p2p_link_share")

        return {
            "payer_vpa": payer_vpas,
            "receiver_vpa": receiver_vpa,
            "payee_name": payee_name,
            "mcc": mcc,
            "category": category,
            "upi_mode": np.where(is_collect == 1, "collect", "pay"),
            "intent_source": intent_src,
            "amount": _clip_amount(rng.lognormal(mean=6.9, sigma=1.1, size=n)),
            "is_new_vpa": rng.binomial(1, 0.35, size=n),
            "is_collect_or_mandate": is_collect,
            "intent_source_risk": intent_risk,
            "txns_last_60s": txns,
            "unique_receivers_60s": uniq,
            "passthrough_delta_sec": np.full(n, DEFAULT_PASSTHROUGH_DELTA_SEC),
            "is_odd_hour": rng.binomial(1, 0.08, size=n),
            "sim_changed_24h": rng.binomial(1, 0.01, size=n),
            "is_new_device": rng.binomial(1, 0.05, size=n),
            "is_verified_merchant": is_ver,
            "label": np.full(n, label, dtype=int),
            "scenario": [name] * n,
        }

    if name == "legit_high_value":
        is_ver = rng.binomial(1, 0.42, size=n)
        high_merchants = [m for m in brand_merchants if m.get("avg_inr", 0) >= 4000]
        b_idx = rng.integers(0, len(high_merchants), size=n)
        recv_p2p, name_p2p = _sample_person_vpa(rng, n)
        receiver_vpa = []
        payee_name = []
        mcc = []
        category = []
        for i in range(n):
            if is_ver[i]:
                m = high_merchants[int(b_idx[i])]
                receiver_vpa.append(m["vpa"])
                payee_name.append(m["payee_name"])
                mcc.append(m["mcc"])
                category.append(m["category"])
            else:
                receiver_vpa.append(recv_p2p[i])
                payee_name.append(name_p2p[i])
                mcc.append("0000")
                category.append(rng.choice(["rent_housing", "education_fee", "family_transfer"]))
        txns = rng.choice([0, 1, 2], size=n, p=[0.78, 0.18, 0.04])
        uniq = np.minimum(txns, rng.choice([0, 1], size=n, p=[0.78, 0.22]))
        return {
            "payer_vpa": payer_vpas,
            "receiver_vpa": receiver_vpa,
            "payee_name": payee_name,
            "mcc": mcc,
            "category": category,
            "upi_mode": ["pay"] * n,
            "intent_source": rng.choice(["in_app_camera", "verified_merchant_app", "direct_paste"], size=n, p=[0.4, 0.35, 0.25]),
            "amount": _clip_amount(rng.lognormal(mean=10.2, sigma=0.62, size=n)),
            "is_new_vpa": rng.binomial(1, 0.45, size=n),
            "is_collect_or_mandate": rng.binomial(1, 0.05, size=n),
            "intent_source_risk": np.clip(rng.normal(0.18, 0.14, size=n), 0.02, 0.65),
            "txns_last_60s": txns,
            "unique_receivers_60s": uniq,
            "passthrough_delta_sec": np.where(rng.random(n) < 0.10, rng.uniform(300, 3000, n), DEFAULT_PASSTHROUGH_DELTA_SEC),
            "is_odd_hour": rng.binomial(1, 0.07, size=n),
            "sim_changed_24h": rng.binomial(1, 0.015, size=n),
            "is_new_device": rng.binomial(1, 0.08, size=n),
            "is_verified_merchant": is_ver,
            "label": np.full(n, label, dtype=int),
            "scenario": [name] * n,
        }

    if name == "legit_late_night":
        night_merchants = [m for m in brand_merchants if m["category"] in ("food_delivery", "cab_transport", "groceries", "entertainment", "pharmacy_health")]
        is_ver = rng.binomial(1, 0.58, size=n)
        b_idx = rng.integers(0, len(night_merchants), size=n)
        recv_p2p, name_p2p = _sample_person_vpa(rng, n)
        receiver_vpa, payee_name, mcc, category = [], [], [], []
        for i in range(n):
            if is_ver[i]:
                m = night_merchants[int(b_idx[i])]
                receiver_vpa.append(m["vpa"])
                payee_name.append(m["payee_name"])
                mcc.append(m["mcc"])
                category.append(m["category"])
            else:
                receiver_vpa.append(recv_p2p[i])
                payee_name.append(name_p2p[i])
                mcc.append("0000")
                category.append("p2p_late_night")
        txns = rng.choice([0, 1, 2], size=n, p=[0.70, 0.24, 0.06])
        uniq = np.minimum(txns, rng.choice([0, 1, 2], size=n, p=[0.70, 0.26, 0.04]))
        return {
            "payer_vpa": payer_vpas,
            "receiver_vpa": receiver_vpa,
            "payee_name": payee_name,
            "mcc": mcc,
            "category": category,
            "upi_mode": ["pay"] * n,
            "intent_source": rng.choice(["verified_merchant_app", "in_app_camera"], size=n, p=[0.6, 0.4]),
            "amount": _clip_amount(rng.lognormal(mean=6.0, sigma=0.9, size=n)),
            "is_new_vpa": rng.binomial(1, 0.28, size=n),
            "is_collect_or_mandate": rng.binomial(1, 0.05, size=n),
            "intent_source_risk": np.clip(rng.normal(0.16, 0.12, size=n), 0.02, 0.60),
            "txns_last_60s": txns,
            "unique_receivers_60s": uniq,
            "passthrough_delta_sec": np.full(n, DEFAULT_PASSTHROUGH_DELTA_SEC),
            "is_odd_hour": np.ones(n, dtype=int),
            "sim_changed_24h": rng.binomial(1, 0.01, size=n),
            "is_new_device": rng.binomial(1, 0.06, size=n),
            "is_verified_merchant": is_ver,
            "label": np.full(n, label, dtype=int),
            "scenario": [name] * n,
        }

    if name == "legit_new_device":
        is_ver = rng.binomial(1, 0.30, size=n)
        b_idx = rng.integers(0, len(brand_merchants), size=n)
        recv_p2p, name_p2p = _sample_person_vpa(rng, n)
        receiver_vpa, payee_name, mcc, category = [], [], [], []
        for i in range(n):
            if is_ver[i]:
                m = brand_merchants[int(b_idx[i])]
                receiver_vpa.append(m["vpa"])
                payee_name.append(m["payee_name"])
                mcc.append(m["mcc"])
                category.append(m["category"])
            else:
                receiver_vpa.append(recv_p2p[i])
                payee_name.append(name_p2p[i])
                mcc.append("0000")
                category.append("p2p_family")
        txns = rng.choice([0, 1, 2], size=n, p=[0.75, 0.20, 0.05])
        uniq = np.minimum(txns, rng.choice([0, 1], size=n, p=[0.75, 0.25]))
        return {
            "payer_vpa": payer_vpas,
            "receiver_vpa": receiver_vpa,
            "payee_name": payee_name,
            "mcc": mcc,
            "category": category,
            "upi_mode": ["pay"] * n,
            "intent_source": rng.choice(["in_app_camera", "verified_merchant_app", "direct_paste"], size=n, p=[0.5, 0.3, 0.2]),
            "amount": _clip_amount(rng.lognormal(mean=6.7, sigma=1.05, size=n)),
            "is_new_vpa": rng.binomial(1, 0.20, size=n),
            "is_collect_or_mandate": rng.binomial(1, 0.03, size=n),
            "intent_source_risk": np.clip(rng.normal(0.14, 0.10, size=n), 0.02, 0.50),
            "txns_last_60s": txns,
            "unique_receivers_60s": uniq,
            "passthrough_delta_sec": np.full(n, DEFAULT_PASSTHROUGH_DELTA_SEC),
            "is_odd_hour": rng.binomial(1, 0.08, size=n),
            "sim_changed_24h": rng.binomial(1, 0.22, size=n),
            "is_new_device": np.ones(n, dtype=int),
            "is_verified_merchant": is_ver,
            "label": np.full(n, label, dtype=int),
            "scenario": [name] * n,
        }

    if name == "legit_small_burst":
        shop_idx = rng.integers(0, len(LOCAL_SHOPS), size=n)
        receiver_vpa = [
            f"{LOCAL_SHOPS[int(i)][0]}{rng.choice(['@ybl', '@okaxis', '@paytm'])}" for i in shop_idx
        ]
        payee_name = [LOCAL_SHOPS[int(i)][1] for i in shop_idx]
        mcc = [LOCAL_SHOPS[int(i)][2] for i in shop_idx]
        category = [LOCAL_SHOPS[int(i)][3] for i in shop_idx]
        txns = rng.integers(2, 6, size=n)
        uniq = np.minimum(txns, rng.integers(1, 4, size=n))
        return {
            "payer_vpa": payer_vpas,
            "receiver_vpa": receiver_vpa,
            "payee_name": payee_name,
            "mcc": mcc,
            "category": category,
            "upi_mode": ["pay"] * n,
            "intent_source": ["in_app_camera"] * n,
            "amount": _clip_amount(rng.lognormal(mean=5.8, sigma=0.85, size=n)),
            "is_new_vpa": rng.binomial(1, 0.30, size=n),
            "is_collect_or_mandate": rng.binomial(1, 0.02, size=n),
            "intent_source_risk": np.clip(rng.normal(0.12, 0.09, size=n), 0.02, 0.45),
            "txns_last_60s": txns,
            "unique_receivers_60s": uniq,
            "passthrough_delta_sec": np.where(rng.random(n) < 0.25, rng.uniform(180, 1800, n), DEFAULT_PASSTHROUGH_DELTA_SEC),
            "is_odd_hour": rng.binomial(1, 0.05, size=n),
            "sim_changed_24h": rng.binomial(1, 0.01, size=n),
            "is_new_device": rng.binomial(1, 0.05, size=n),
            "is_verified_merchant": rng.binomial(1, 0.45, size=n),
            "label": np.full(n, label, dtype=int),
            "scenario": [name] * n,
        }

    # ---------------- FRAUD SCENARIOS ----------------
    if name == "brand_homoglyph":
        idx = rng.integers(0, len(HOMOGLYPH_SCAMS), size=n)
        receiver_vpa = [HOMOGLYPH_SCAMS[int(i)][0] for i in idx]
        payee_name = [HOMOGLYPH_SCAMS[int(i)][1] for i in idx]
        is_collect = rng.binomial(1, 0.58, size=n)
        upi_mode = np.where(is_collect == 1, rng.choice(["collect", "mandate"], size=n), "pay")
        is_qr = rng.random(n) < 0.28
        intent_src = np.where(
            is_qr,
            "in_app_camera",
            rng.choice(["com.whatsapp", "com.google.android.apps.messaging", "com.android.chrome", "com.google.android.gm"], size=n, p=[0.42, 0.30, 0.18, 0.10]),
        )
        intent_risk = np.where(
            is_qr,
            rng.uniform(0.05, 0.25, size=n),
            np.clip(rng.normal(0.76, 0.14, size=n), 0.35, 1.0),
        )
        txns = rng.choice([0, 1, 2, 3], size=n, p=[0.45, 0.30, 0.15, 0.10])
        uniq = np.minimum(txns, rng.choice([0, 1, 2], size=n, p=[0.45, 0.40, 0.15]))
        return {
            "payer_vpa": payer_vpas,
            "receiver_vpa": receiver_vpa,
            "payee_name": payee_name,
            "mcc": ["0000"] * n,
            "category": ["scam_brand_phishing"] * n,
            "upi_mode": upi_mode,
            "intent_source": intent_src,
            "amount": _clip_amount(rng.lognormal(mean=8.4, sigma=1.1, size=n)),
            "is_new_vpa": rng.binomial(1, 0.92, size=n),
            "is_collect_or_mandate": is_collect,
            "intent_source_risk": intent_risk,
            "txns_last_60s": txns,
            "unique_receivers_60s": uniq,
            "passthrough_delta_sec": np.where(rng.random(n) < 0.25, rng.uniform(20, 240, n), DEFAULT_PASSTHROUGH_DELTA_SEC),
            "is_odd_hour": rng.binomial(1, 0.24, size=n),
            "sim_changed_24h": rng.binomial(1, 0.06, size=n),
            "is_new_device": rng.binomial(1, 0.14, size=n),
            "is_verified_merchant": np.zeros(n, dtype=int),
            "label": np.full(n, label, dtype=int),
            "scenario": [name] * n,
        }

    if name == "rogue_collect_mandate":
        idx = rng.integers(0, len(MANDATE_SCAMS), size=n)
        receiver_vpa = [MANDATE_SCAMS[int(i)][0] for i in idx]
        payee_name = [MANDATE_SCAMS[int(i)][1] for i in idx]
        upi_mode = rng.choice(["collect", "mandate"], size=n, p=[0.55, 0.45])
        is_qr = rng.random(n) < 0.22
        intent_src = np.where(
            is_qr,
            "in_app_camera",
            rng.choice(["com.whatsapp", "com.google.android.apps.messaging", "org.telegram.messenger", "com.android.chrome"], size=n, p=[0.45, 0.25, 0.15, 0.15]),
        )
        intent_risk = np.where(
            is_qr,
            rng.uniform(0.05, 0.28, size=n),
            np.clip(rng.normal(0.82, 0.12, size=n), 0.45, 1.0),
        )
        txns = rng.choice([0, 1, 2, 3], size=n, p=[0.48, 0.32, 0.14, 0.06])
        uniq = np.minimum(txns, rng.choice([0, 1, 2], size=n, p=[0.48, 0.38, 0.14]))
        return {
            "payer_vpa": payer_vpas,
            "receiver_vpa": receiver_vpa,
            "payee_name": payee_name,
            "mcc": ["0000"] * n,
            "category": ["scam_rogue_mandate"] * n,
            "upi_mode": upi_mode,
            "intent_source": intent_src,
            "amount": _clip_amount(rng.lognormal(mean=8.2, sigma=1.25, size=n)),
            "is_new_vpa": rng.binomial(1, 0.90, size=n),
            "is_collect_or_mandate": np.ones(n, dtype=int),
            "intent_source_risk": intent_risk,
            "txns_last_60s": txns,
            "unique_receivers_60s": uniq,
            "passthrough_delta_sec": np.where(rng.random(n) < 0.20, rng.uniform(15, 300, n), DEFAULT_PASSTHROUGH_DELTA_SEC),
            "is_odd_hour": rng.binomial(1, 0.22, size=n),
            "sim_changed_24h": rng.binomial(1, 0.05, size=n),
            "is_new_device": rng.binomial(1, 0.12, size=n),
            "is_verified_merchant": np.zeros(n, dtype=int),
            "label": np.full(n, label, dtype=int),
            "scenario": [name] * n,
        }

    if name == "digital_arrest":
        idx = rng.integers(0, len(DIGITAL_ARREST_SCAMS), size=n)
        receiver_vpa = [DIGITAL_ARREST_SCAMS[int(i)][0] for i in idx]
        payee_name = [DIGITAL_ARREST_SCAMS[int(i)][1] for i in idx]
        is_collect = rng.binomial(1, 0.30, size=n)
        intent_src = rng.choice(["com.whatsapp", "org.telegram.messenger", "com.google.android.apps.messaging"], size=n, p=[0.65, 0.20, 0.15])
        txns = rng.choice([0, 1, 2, 3, 4], size=n, p=[0.30, 0.30, 0.22, 0.12, 0.06])
        uniq = np.minimum(txns, rng.choice([0, 1, 2, 3], size=n, p=[0.30, 0.42, 0.18, 0.10]))
        return {
            "payer_vpa": payer_vpas,
            "receiver_vpa": receiver_vpa,
            "payee_name": payee_name,
            "mcc": ["0000"] * n,
            "category": ["scam_digital_arrest"] * n,
            "upi_mode": np.where(is_collect == 1, "collect", "pay"),
            "intent_source": intent_src,
            "amount": _clip_amount(rng.lognormal(mean=11.1, sigma=0.72, size=n)),
            "is_new_vpa": rng.binomial(1, 0.95, size=n),
            "is_collect_or_mandate": is_collect,
            "intent_source_risk": np.clip(rng.normal(0.84, 0.11, size=n), 0.48, 1.0),
            "txns_last_60s": txns,
            "unique_receivers_60s": uniq,
            "passthrough_delta_sec": np.where(rng.random(n) < 0.35, rng.uniform(10, 120, n), DEFAULT_PASSTHROUGH_DELTA_SEC),
            "is_odd_hour": rng.binomial(1, 0.28, size=n),
            "sim_changed_24h": rng.binomial(1, 0.04, size=n),
            "is_new_device": rng.binomial(1, 0.10, size=n),
            "is_verified_merchant": np.zeros(n, dtype=int),
            "label": np.full(n, label, dtype=int),
            "scenario": [name] * n,
        }

    if name == "sim_swap_takeover":
        recv_p2p, name_p2p = _sample_person_vpa(rng, n)
        is_collect = rng.binomial(1, 0.18, size=n)
        txns = rng.integers(1, 6, size=n)
        uniq = np.minimum(txns, rng.integers(1, 4, size=n))
        return {
            "payer_vpa": payer_vpas,
            "receiver_vpa": recv_p2p,
            "payee_name": name_p2p,
            "mcc": ["0000"] * n,
            "category": ["scam_sim_swap"] * n,
            "upi_mode": np.where(is_collect == 1, "collect", "pay"),
            "intent_source": rng.choice(["unknown", "direct_paste", "com.android.chrome"], size=n, p=[0.6, 0.25, 0.15]),
            "amount": _clip_amount(rng.lognormal(mean=10.0, sigma=0.9, size=n)),
            "is_new_vpa": rng.binomial(1, 0.93, size=n),
            "is_collect_or_mandate": is_collect,
            "intent_source_risk": np.clip(rng.normal(0.45, 0.24, size=n), 0.05, 0.95),
            "txns_last_60s": txns,
            "unique_receivers_60s": uniq,
            "passthrough_delta_sec": np.where(rng.random(n) < 0.45, rng.uniform(5, 90, n), DEFAULT_PASSTHROUGH_DELTA_SEC),
            "is_odd_hour": rng.binomial(1, 0.68, size=n),
            "sim_changed_24h": np.ones(n, dtype=int),
            "is_new_device": rng.binomial(1, 0.92, size=n),
            "is_verified_merchant": np.zeros(n, dtype=int),
            "label": np.full(n, label, dtype=int),
            "scenario": [name] * n,
        }

    if name == "mule_hopping":
        prefixes = rng.choice(MULE_PREFIXES, size=n)
        node_ids = rng.integers(10, 999, size=n)
        handles = rng.choice(["@ybl", "@paytm", "@okaxis", "@ibl", "@axl"], size=n)
        receiver_vpa = [f"{p}{nid}{h}" for p, nid, h in zip(prefixes, node_ids, handles)]
        payee_name = [f"Account {nid}" for nid in node_ids]
        txns = rng.integers(3, 18, size=n)
        uniq = np.minimum(txns, rng.integers(3, 13, size=n))
        return {
            "payer_vpa": payer_vpas,
            "receiver_vpa": receiver_vpa,
            "payee_name": payee_name,
            "mcc": ["0000"] * n,
            "category": ["scam_mule_hop"] * n,
            "upi_mode": ["pay"] * n,
            "intent_source": rng.choice(["unknown", "direct_paste"], size=n, p=[0.75, 0.25]),
            "amount": _clip_amount(rng.lognormal(mean=9.0, sigma=1.0, size=n)),
            "is_new_vpa": rng.binomial(1, 0.88, size=n),
            "is_collect_or_mandate": rng.binomial(1, 0.12, size=n),
            "intent_source_risk": np.clip(rng.normal(0.55, 0.20, size=n), 0.15, 0.95),
            "txns_last_60s": txns,
            "unique_receivers_60s": uniq,
            "passthrough_delta_sec": np.clip(rng.uniform(1.0, 58.0, size=n), 0.0, 120.0),
            "is_odd_hour": rng.binomial(1, 0.42, size=n),
            "sim_changed_24h": rng.binomial(1, 0.25, size=n),
            "is_new_device": rng.binomial(1, 0.48, size=n),
            "is_verified_merchant": np.zeros(n, dtype=int),
            "label": np.full(n, label, dtype=int),
            "scenario": [name] * n,
        }

    # stealth_mixed_fraud
    idx = rng.integers(0, len(STEALTH_SCAMS), size=n)
    receiver_vpa = [STEALTH_SCAMS[int(i)][0] for i in idx]
    payee_name = [STEALTH_SCAMS[int(i)][1] for i in idx]
    is_collect = rng.binomial(1, 0.32, size=n)
    txns = rng.choice([0, 1, 2], size=n, p=[0.60, 0.28, 0.12])
    uniq = np.minimum(txns, rng.choice([0, 1, 2], size=n, p=[0.60, 0.32, 0.08]))
    return {
        "payer_vpa": payer_vpas,
        "receiver_vpa": receiver_vpa,
        "payee_name": payee_name,
        "mcc": ["0000"] * n,
        "category": ["scam_social_eng"] * n,
        "upi_mode": np.where(is_collect == 1, "collect", "pay"),
        "intent_source": rng.choice(["com.whatsapp", "com.android.chrome", "com.google.android.apps.messaging", "direct_paste"], size=n, p=[0.35, 0.25, 0.20, 0.20]),
        "amount": _clip_amount(rng.lognormal(mean=7.6, sigma=1.0, size=n)),
        "is_new_vpa": rng.binomial(1, 0.72, size=n),
        "is_collect_or_mandate": is_collect,
        "intent_source_risk": np.clip(rng.normal(0.58, 0.20, size=n), 0.15, 0.95),
        "txns_last_60s": txns,
        "unique_receivers_60s": uniq,
        "passthrough_delta_sec": np.where(rng.random(n) < 0.25, rng.uniform(45, 300, n), DEFAULT_PASSTHROUGH_DELTA_SEC),
        "is_odd_hour": rng.binomial(1, 0.20, size=n),
        "sim_changed_24h": rng.binomial(1, 0.08, size=n),
        "is_new_device": rng.binomial(1, 0.18, size=n),
        "is_verified_merchant": np.zeros(n, dtype=int),
        "label": np.full(n, label, dtype=int),
        "scenario": [name] * n,
    }


SCENARIO_WEIGHTS: list[tuple[str, int, float]] = [
    # Legitimate (86%)
    ("normal_p2p", 0, 0.30),
    ("verified_merchant", 0, 0.22),
    ("legit_chat_or_browser", 0, 0.11),
    ("legit_high_value", 0, 0.08),
    ("legit_late_night", 0, 0.05),
    ("legit_new_device", 0, 0.05),
    ("legit_small_burst", 0, 0.05),
    # Fraud (14%)
    ("brand_homoglyph", 1, 0.032),
    ("rogue_collect_mandate", 1, 0.030),
    ("digital_arrest", 1, 0.022),
    ("sim_swap_takeover", 1, 0.020),
    ("mule_hopping", 1, 0.020),
    ("stealth_mixed_fraud", 1, 0.016),
]


def generate_dataset(
    n_samples: int = 100_000,
    seed: int = 42,
    label_noise: float = 0.01,
) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    official_vpas, brand_merchants = _load_merchants()
    brand_scorer = BrandSimilarityScorer()

    frames: list[pd.DataFrame] = []
    allocated = 0
    for idx, (name, label, weight) in enumerate(SCENARIO_WEIGHTS):
        count = (n_samples - allocated) if idx == len(SCENARIO_WEIGHTS) - 1 else int(round(n_samples * weight))
        allocated += count
        frames.append(pd.DataFrame(_build_scenario(name, label, count, rng, official_vpas, brand_merchants)))

    full = pd.concat(frames, ignore_index=True)

    # Compute exact `vpa_brand_similarity_score` via BrandSimilarityScorer (cached per unique VPA)
    unique_vpas = full["receiver_vpa"].unique().tolist()
    sim_cache = {vpa: brand_scorer.score(vpa)[0] for vpa in unique_vpas}
    full["vpa_brand_similarity_score"] = full["receiver_vpa"].map(sim_cache).astype(float)

    # Shuffle, attach realistic tx_id, IST timestamps, and 12-digit UTRs
    full = full.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    full["timestamp"] = _sample_timestamps(rng, full["is_odd_hour"].to_numpy())
    full["utr"] = _sample_utrs(rng, len(full))
    full["tx_id"] = [f"TXN2026{i:06d}" for i in range(1, len(full) + 1)]

    if label_noise > 0:
        flip_mask = rng.random(len(full)) < label_noise
        full.loc[flip_mask, "label"] = 1 - full.loc[flip_mask, "label"]

    full["amount"] = full["amount"].round(2)
    full["vpa_brand_similarity_score"] = full["vpa_brand_similarity_score"].round(4)
    full["intent_source_risk"] = full["intent_source_risk"].round(4)
    full["passthrough_delta_sec"] = full["passthrough_delta_sec"].round(2)

    meta_cols = [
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
    ]
    ordered_cols = meta_cols + list(FEATURE_NAMES) + ["label", "scenario"]
    return full[ordered_cols]


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate realistic 100k everyday UPI dataset.")
    parser.add_argument("--n-samples", type=int, default=100_000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--label-noise", type=float, default=0.01)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT_PATH)
    args = parser.parse_args()

    df = generate_dataset(n_samples=args.n_samples, seed=args.seed, label_noise=args.label_noise)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(args.output, index=False, encoding="utf-8")

    print(f"Saved {len(df):,} rows ({len(df.columns)} columns) to {args.output}")
    print(f"Fraud rate: {df['label'].mean():.2%} ({int(df['label'].sum()):,} fraud / {int((1 - df['label']).sum()):,} legit)")
    print(f"Unique payer VPAs: {df['payer_vpa'].nunique():,} | Unique receiver VPAs: {df['receiver_vpa'].nunique():,}")
    print("\nTop 10 receiver VPAs:")
    print(df["receiver_vpa"].value_counts().head(10).to_string())
    print("\nCategory distribution:")
    print(df["category"].value_counts().head(15).to_string())


if __name__ == "__main__":
    main()
