"""Interactive terminal tester for the UPI Fraud ML pipeline.

Usage (from backend/):
    .\\.venv\\Scripts\\python.exe -m ml_training.interactive_test
"""

from __future__ import annotations

import warnings

warnings.filterwarnings("ignore", category=UserWarning)

from app.core.features import BrandSimilarityScorer, INTENT_SOURCE_RISK_MAP
from app.core.ml_inference import UPIFraudScorer
from app.core.shap_worker import AsyncShapExplainer


INTENT_CHOICES = {
    "1": ("in_app_camera", "Trusted in-app QR camera scan (0.05)"),
    "2": ("verified_merchant_app", "Verified merchant app handoff (0.05)"),
    "3": ("direct_paste", "Direct pasted link (0.25)"),
    "4": ("chrome_extension", "Chrome Extension / webpage (0.35)"),
    "5": ("com.google.android.gm", "Email link (0.65)"),
    "6": ("com.google.android.apps.messaging", "SMS link (0.75)"),
    "7": ("com.whatsapp", "WhatsApp link (0.88)"),
    "8": ("org.telegram.messenger", "Telegram link (0.92)"),
    "9": ("unknown", "Unknown referrer (0.70)"),
}


def _ask_str(prompt: str, default: str) -> str:
    raw = input(f"{prompt} [{default}]: ").strip()
    return raw if raw else default


def _ask_float(prompt: str, default: float) -> float:
    while True:
        raw = input(f"{prompt} [{default}]: ").strip()
        if not raw:
            return default
        try:
            return float(raw)
        except ValueError:
            print("  Please enter a valid number.")


def _ask_int(prompt: str, default: int) -> int:
    while True:
        raw = input(f"{prompt} [{default}]: ").strip()
        if not raw:
            return default
        try:
            return int(raw)
        except ValueError:
            print("  Please enter a valid integer.")


def _ask_bool(prompt: str, default: bool = False) -> int:
    hint = "Y/n" if default else "y/N"
    raw = input(f"{prompt} [{hint}]: ").strip().lower()
    if not raw:
        return 1 if default else 0
    return 1 if raw in ("y", "yes", "1", "true") else 0


def _ask_intent() -> str:
    print("\nIntent source:")
    for key, (_, desc) in INTENT_CHOICES.items():
        print(f"  {key}. {desc}")
    choice = input("Choose 1-9 [1]: ").strip() or "1"
    if choice in INTENT_CHOICES:
        return INTENT_CHOICES[choice][0]
    if choice in INTENT_SOURCE_RISK_MAP:
        return choice
    print("  Unknown choice, defaulting to 'unknown'.")
    return "unknown"


def _print_result(
    vpa: str,
    sim: float,
    closest: str | None,
    keywords: list[str],
    scorer: UPIFraudScorer,
    explainer: AsyncShapExplainer,
    features: dict,
) -> None:
    res = scorer.score(features)
    top, _ = explainer.explain(res.features, top_k=3)

    print("\n" + "=" * 62)
    print(f"  VPA              : {vpa}")
    print(f"  Brand Similarity : {sim:.3f} (closest={closest}, keywords={keywords})")
    print(f"  Risk Score       : {res.risk_score:.4f}")
    print(f"  Tier             : {res.tier}")
    print(f"  Action           : {res.action} (cooldown={res.cooldown_seconds}s)")
    print(f"  ONNX Latency     : {res.inference_ms:.3f} ms")
    print(f"  Message          : {res.message}")
    print("  Top 3 SHAP Reasons:")
    for c in top:
        sign = "▲" if c.shap_value >= 0 else "▼"
        print(f"    {sign} {c.shap_value:+.2f}  {c.label}")
    print("=" * 62 + "\n")


def main() -> None:
    print("Loading brand matcher, ONNX model, and SHAP explainer...")
    brand_scorer = BrandSimilarityScorer()
    scorer = UPIFraudScorer()
    explainer = AsyncShapExplainer()
    print("Ready! Press Enter to accept any [default]. Type 'q' at VPA prompt to quit.\n")

    while True:
        try:
            vpa = input("Recipient VPA (or 'q' to quit) [besc0m@okaxis]: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            break

        if vpa.lower() in ("q", "quit", "exit"):
            print("Exiting.")
            break
        if not vpa:
            vpa = "besc0m@okaxis"

        sim, closest, keywords = brand_scorer.score(vpa)
        amount = _ask_float("Amount (INR)", 4890.0)
        is_new_vpa = _ask_bool("First-time / new VPA?", True)
        is_verified_merchant = _ask_bool("Verified merchant (valid MCC + signature)?", False)
        is_collect_or_mandate = _ask_bool("COLLECT or AutoPay MANDATE request?", False)
        intent_source = _ask_intent()
        is_odd_hour = _ask_bool("Odd hour (00:00-05:00)?", False)
        sim_changed_24h = _ask_bool("SIM changed in last 24h?", False)
        is_new_device = _ask_bool("New / unrecognized device?", False)
        txns_last_60s = _ask_int("Outbound txns in last 60s", 0)
        unique_receivers_60s = _ask_int("Unique receivers in last 60s", 0)
        passthrough_delta_sec = _ask_float("Pass-through delta sec (3600 = none)", 3600.0)

        features = {
            "amount": amount,
            "is_new_vpa": is_new_vpa,
            "vpa_brand_similarity_score": sim,
            "is_collect_or_mandate": is_collect_or_mandate,
            "intent_source_risk": intent_source,
            "txns_last_60s": txns_last_60s,
            "unique_receivers_60s": unique_receivers_60s,
            "passthrough_delta_sec": passthrough_delta_sec,
            "is_odd_hour": is_odd_hour,
            "sim_changed_24h": sim_changed_24h,
            "is_new_device": is_new_device,
            "is_verified_merchant": is_verified_merchant,
        }
        _print_result(vpa, sim, closest, keywords, scorer, explainer, features)


if __name__ == "__main__":
    main()
