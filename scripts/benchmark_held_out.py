"""
Benchmark Held-Out Cohort (data/new_eval_dataset/)
==================================================
Runs empirical evaluation on both baseline MalwareGraphSAGE and ImprovedGraphShield.
"""

import sys
from pathlib import Path
import pandas as pd
from sklearn.metrics import accuracy_score, balanced_accuracy_score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.web.config import WebAppConfig
from src.web.pipeline import WebAnalysisPipeline


def evaluate_cohort(checkpoint_path: str, model_tag: str, output_csv: Path) -> pd.DataFrame:
    config = WebAppConfig.load()
    config.models["reduced_arm"].checkpoint_path = checkpoint_path
    config.models["reduced_arm"].name = f"Evaluated ({model_tag})"
    pipeline = WebAnalysisPipeline.for_evaluation(config)

    manifest_p = PROJECT_ROOT / "data" / "new_eval_dataset" / "dataset_manifest.csv"
    df_manifest = pd.read_csv(manifest_p)

    # Test representative set across threat categories: ransomware, APT, worm, trojan, .NET stubs, non-PE, clean utilities
    selected_ids = [
        "malware_locky",
        "malware_petrwrap",
        "malware_thanos",
        "malware_rex",
        "malware_asprox",
        "malware_regin",
        "malware_conficker_kido",
        "malware_satana",
        "benign_pipelist",
        "benign_movefile",
        "benign_whois",
        "benign_sync",
    ]

    print("=" * 75)
    print(f"BENCHMARKING HELD-OUT COHORT: {model_tag}")
    print(f"Checkpoint: {checkpoint_path}")
    print("=" * 75)

    records = []
    for s_id in selected_ids:
        rows = df_manifest[df_manifest["sample_id"] == s_id]
        if len(rows) == 0:
            continue
        row = rows.iloc[0]
        abs_p = PROJECT_ROOT / "data" / "new_eval_dataset" / row["relative_path"]
        if not abs_p.exists():
            print(f"  [MISSING] {s_id}")
            continue

        res = pipeline.analyze_binary(str(abs_p), arm="reduced")
        pred_lbl = 1 if res.verdict == "MALWARE" else (0 if res.verdict == "BENIGN" else None)
        is_corr = (pred_lbl == int(row["ground_truth_label"])) if pred_lbl is not None else None

        rec = {
            "model": model_tag,
            "sample_id": s_id,
            "family": row["family"],
            "category": row["category"],
            "architecture": row["architecture"],
            "ground_truth_class": row["ground_truth_class"],
            "ground_truth_label": int(row["ground_truth_label"]),
            "decision": res.decision,
            "verdict": res.verdict,
            "prob_malware": res.probability_malware,
            "delta_z": res.delta_z,
            "confidence": res.confidence,
            "is_correct": is_corr,
            "abstention_code": res.abstention_code,
            "abstention_reason": res.abstention_reason,
            "nodes": res.graph_metrics.get("num_nodes"),
            "edges": res.graph_metrics.get("num_edges"),
            "elapsed_s": res.elapsed_time_s,
        }
        records.append(rec)
        sym = "[ABSTAIN]" if res.decision == "ABSTAINED" else ("[PASS]" if is_corr else "[FAIL]")
        print(f"  {sym:9s} {s_id:25s} | True: {row['ground_truth_class']:7s} | Pred: {str(res.verdict):7s} | Dec: {res.decision:9s} | ProbMal: {res.probability_malware}")

    df_out = pd.DataFrame(records)
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    df_out.to_csv(output_csv, index=False)
    print(f"\nSaved results to {output_csv}")
    return df_out


if __name__ == "__main__":
    baseline_ckpt = "outputs/local_run_phase5/reduced/reduced_best.pt"
    improved_ckpt = "outputs/improved_graphsage_lofo/reduced/fold4_mediyes/lofo_reduced_best.pt"

    out_base = PROJECT_ROOT / "outputs" / "new_dataset_evaluation" / "held_out_baseline_eval.csv"
    out_imp = PROJECT_ROOT / "outputs" / "new_dataset_evaluation" / "held_out_improved_eval.csv"

    print("\n>>> EVALUATING BASELINE MODEL <<<")
    df_base = evaluate_cohort(baseline_ckpt, "MalwareGraphSAGE_Baseline", out_base)

    print("\n>>> EVALUATING IMPROVED GRAPHSHIELD <<<")
    df_imp = evaluate_cohort(improved_ckpt, "ImprovedGraphShield", out_imp)

    print("\n" + "=" * 75)
    print("HELD-OUT EVALUATION COMPLETE")
    print("=" * 75)
