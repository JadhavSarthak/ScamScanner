"""End-to-end smoke test for brand similarity, ONNX inference, and SHAP explanations.

Usage:
    python -m ml_training.verify_pipeline
"""

from __future__ import annotations

from app.core.features import BrandSimilarityScorer
from app.core.ml_inference import UPIFraudScorer
from app.core.shap_worker import AsyncShapExplainer


def main() -> None:
    print("=== 1. Brand Homoglyph Similarity Check ===")
    brand_scorer = BrandSimilarityScorer()
    test_vpas = [
        "besc0m@okaxis",
        "bеsсоm.bill@ybl",          # Cyrillic е, с, о
        "amazonrefund@okicici",
        "officialhdfcbank1@paytm",
        "rahulsharma92@okhdfcbank",
        "swiggy@icici",
    ]
    for vpa in test_vpas:
        score, match, keywords = brand_scorer.score(vpa)
        print(f"  {vpa:<28} sim={score:.3f}  closest={str(match):<12} keywords={keywords}")

    print("\n=== 2. ONNX Inference + Async SHAP Demo Cases ===")
    scorer = UPIFraudScorer()
    explainer = AsyncShapExplainer()

    cases: list[tuple[str, str, dict]] = [
        (
            "Normal P2P (Friend Lunch Split)",
            "rahulsharma92@okhdfcbank",
            {
                "amount": 450,
                "is_new_vpa": 0,
                "vpa_brand_similarity_score": brand_scorer.score("rahulsharma92@okhdfcbank")[0],
                "is_collect_or_mandate": 0,
                "intent_source_risk": "in_app_camera",
                "txns_last_60s": 0,
                "unique_receivers_60s": 0,
                "passthrough_delta_sec": 3600,
                "is_odd_hour": 0,
                "sim_changed_24h": 0,
                "is_new_device": 0,
                "is_verified_merchant": 0,
            },
        ),
        (
            "Verified Merchant (Late-Night Swiggy)",
            "swiggy@icici",
            {
                "amount": 680,
                "is_new_vpa": 0,
                "vpa_brand_similarity_score": brand_scorer.score("swiggy@icici")[0],
                "is_collect_or_mandate": 0,
                "intent_source_risk": "verified_merchant_app",
                "txns_last_60s": 0,
                "unique_receivers_60s": 0,
                "passthrough_delta_sec": 3600,
                "is_odd_hour": 1,
                "sim_changed_24h": 0,
                "is_new_device": 0,
                "is_verified_merchant": 1,
            },
        ),
        (
            "Fake BESCOM Mandate (Chrome Ext Demo)",
            "besc0m@okaxis",
            {
                "amount": 4890,
                "is_new_vpa": 1,
                "vpa_brand_similarity_score": brand_scorer.score("besc0m@okaxis")[0],
                "is_collect_or_mandate": 1,
                "intent_source_risk": "chrome_extension",
                "txns_last_60s": 1,
                "unique_receivers_60s": 1,
                "passthrough_delta_sec": 3600,
                "is_odd_hour": 0,
                "sim_changed_24h": 0,
                "is_new_device": 0,
                "is_verified_merchant": 0,
            },
        ),
        (
            "WhatsApp Collect Link (Mobile Demo)",
            "amazonrefund@okicici",
            {
                "amount": 18500,
                "is_new_vpa": 1,
                "vpa_brand_similarity_score": brand_scorer.score("amazonrefund@okicici")[0],
                "is_collect_or_mandate": 1,
                "intent_source_risk": "com.whatsapp",
                "txns_last_60s": 1,
                "unique_receivers_60s": 1,
                "passthrough_delta_sec": 3600,
                "is_odd_hour": 0,
                "sim_changed_24h": 0,
                "is_new_device": 0,
                "is_verified_merchant": 0,
            },
        ),
        (
            "SIM Swap + New Device + 3 AM Drain",
            "mule99@ybl",
            {
                "amount": 45000,
                "is_new_vpa": 1,
                "vpa_brand_similarity_score": brand_scorer.score("mule99@ybl")[0],
                "is_collect_or_mandate": 0,
                "intent_source_risk": "unknown",
                "txns_last_60s": 2,
                "unique_receivers_60s": 2,
                "passthrough_delta_sec": 3600,
                "is_odd_hour": 1,
                "sim_changed_24h": 1,
                "is_new_device": 1,
                "is_verified_merchant": 0,
            },
        ),
        (
            "Legit Friend WhatsApp Link (No False Block)",
            "arjun.verma@okaxis",
            {
                "amount": 1200,
                "is_new_vpa": 0,
                "vpa_brand_similarity_score": brand_scorer.score("arjun.verma@okaxis")[0],
                "is_collect_or_mandate": 0,
                "intent_source_risk": "com.whatsapp",
                "txns_last_60s": 0,
                "unique_receivers_60s": 0,
                "passthrough_delta_sec": 3600,
                "is_odd_hour": 0,
                "sim_changed_24h": 0,
                "is_new_device": 0,
                "is_verified_merchant": 0,
            },
        ),
        (
            "Printed Fake BESCOM QR (Camera Scan, No Chat Ref)",
            "besc0m@okaxis",
            {
                "amount": 3200,
                "is_new_vpa": 1,
                "vpa_brand_similarity_score": brand_scorer.score("besc0m@okaxis")[0],
                "is_collect_or_mandate": 0,
                "intent_source_risk": "in_app_camera",
                "txns_last_60s": 0,
                "unique_receivers_60s": 0,
                "passthrough_delta_sec": 3600,
                "is_odd_hour": 0,
                "sim_changed_24h": 0,
                "is_new_device": 0,
                "is_verified_merchant": 0,
            },
        ),
        (
            "3-Hop Automated Mule Burst",
            "cashout.node3@paytm",
            {
                "amount": 12000,
                "is_new_vpa": 1,
                "vpa_brand_similarity_score": brand_scorer.score("cashout.node3@paytm")[0],
                "is_collect_or_mandate": 0,
                "intent_source_risk": "unknown",
                "txns_last_60s": 8,
                "unique_receivers_60s": 5,
                "passthrough_delta_sec": 14,
                "is_odd_hour": 1,
                "sim_changed_24h": 0,
                "is_new_device": 1,
                "is_verified_merchant": 0,
            },
        ),
    ]

    for i, (title, vpa, raw) in enumerate(cases, start=1):
        res = scorer.score(raw)
        audit = explainer.process_background_task(
            tx_id=f"DEMO-{i:03d}",
            raw_features=res.features,
            risk_score=res.risk_score,
            tier=res.tier,
            inference_ms=res.inference_ms,
            vpa=vpa,
        )
        print(
            f"\n[{i}] {title}\n"
            f"    VPA={vpa} | score={res.risk_score:.4f} | tier={res.tier} | "
            f"action={res.action} | latency={res.inference_ms:.3f} ms\n"
            f"    SHAP: {audit['summary']}"
        )


if __name__ == "__main__":
    main()
