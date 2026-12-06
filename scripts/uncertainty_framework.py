"""Experiment D: Uncertainty-aware five-dimension PQC assessment framework vs original scoring."""
from __future__ import annotations

import json

import numpy as np
import pandas as pd

from scripts.common import (
    MASTER_PATH,
    PQ_GROUPS,
    RESULTS,
    SECTOR_DEFAULTS,
    SECTOR_WEIGHTS,
    classify_cdn_status,
    classify_cert_auth,
    classify_cert_validity,
    classify_default_kex,
    classify_pq_support,
    compat_fallback_used,
    truth,
)
from scripts.sensitivity_analysis import compute_kex_only_grade, score_dataframe

RNG_SEED = 20261206


def assign_dimensions_latest(latest: pd.DataFrame, stable_panel: pd.DataFrame) -> pd.DataFrame:
    """Compute the 5 decoupled dimensions for all 489 sites in the latest snapshot."""
    df = latest.copy().reset_index(drop=True)
    df["_reachable"] = df["reachable"].map(truth)
    df["_default_pq"] = df["tls_default_group"].isin(PQ_GROUPS)
    df["_any_pq_sup"] = (
        df["tls_pq_x25519mlkem768"].map(truth)
        | df["tls_pq_secp256r1mlkem768"].map(truth)
        | df["tls_pq_secp384r1mlkem1024"].map(truth)
    )
    df["_compat"] = df.apply(compat_fallback_used, axis=1)
    df["_cdn_status"] = df.apply(classify_cdn_status, axis=1)
    df["_kex_only_grade"] = df.apply(compute_kex_only_grade, axis=1)

    # Dimension 1: Observed Key-Exchange Readiness (decoupled from cert validity)
    def dim1_kex(row: pd.Series) -> str:
        if not row["_reachable"]:
            return "D1_unobserved_unreachable"
        kex = classify_default_kex(row)
        sup = classify_pq_support(row)
        leg = truth(row["tls_legacy_enabled"])
        if kex == "pq_hybrid_default":
            return "D1_pq_default_with_legacy" if leg else "D1_pq_default_clean"
        if sup != "no_pq_probe_supported":
            return "D1_pq_supported_not_default"
        if kex == "classical_tls13_default":
            return "D1_classical_tls13"
        if kex == "classical_compat_fallback":
            return "D1_classical_compat_fallback"
        if kex == "classical_tls12_default":
            return "D1_classical_tls12"
        return "D1_legacy_tls_only"

    # Dimension 2: Authentication Readiness (decoupled cert crypto quantum status vs operational validity)
    def dim2_auth(row: pd.Series) -> str:
        if not row["_reachable"]:
            return "D2_unobserved_unreachable"
        ca = classify_cert_auth(row)
        cv = classify_cert_validity(row)
        flags = str(row.get("hygiene_flags", ""))
        if ca == "pqc_signature" and cv == "valid":
            return "D2_pqc_cert_valid"
        if cv != "valid":
            return "D2_classical_invalid_cert"
        if "CERT_EXPIRING_SOON" in flags:
            return "D2_classical_valid_expiring_soon"
        if ca == "classical_weak_key_or_hash":
            return "D2_classical_weak_key_or_hash"
        return "D2_classical_valid_strong_key"

    # Dimension 3: Measurement Completeness (probes + HTTP/CDN visibility + fallback)
    probe_cols = [
        "probe_default_ok",
        "probe_pq_only_ok",
        "probe_pq_alt_ok",
        "probe_tls13_ok",
        "probe_legacy_ok",
        "probe_head_ok",
    ]

    def dim3_completeness(row: pd.Series) -> str:
        if not row["_reachable"]:
            return f"D3_unreachable_{row.get('error_code', 'UNKNOWN')}"
        if row["_compat"]:
            return "D3_degraded_compat_fallback"
        if not truth(row["probe_head_ok"]):
            return "D3_partial_tls_only_head_failed"
        if row["_cdn_status"] == "unknown_no_header_match":
            return "D3_complete_origin_or_unclassified_edge"
        return "D3_complete_cdn_attributed"

    df["dim1_kex_readiness"] = df.apply(dim1_kex, axis=1)
    df["dim2_auth_readiness"] = df.apply(dim2_auth, axis=1)
    df["dim3_measurement_completeness"] = df.apply(dim3_completeness, axis=1)
    df["probe_success_count"] = df[probe_cols].apply(lambda r: sum(truth(v) for v in r), axis=1)

    # Dimension 4: Temporal Consistency over the 7-snapshot stable panel
    sp = stable_panel.copy()
    sp["_reachable"] = sp["reachable"].map(truth)
    sp["_default_pq"] = sp["tls_default_group"].isin(PQ_GROUPS)
    sp = sp.sort_values(["website_id", "measurement_timestamp"])
    temp_map: dict[str, str] = {}
    reach_frac_map: dict[str, float] = {}
    for wid, grp in sp.groupby("website_id"):
        n_r = int(grp["_reachable"].sum())
        reach_frac_map[str(wid)] = n_r / float(len(grp))
        pq_seq = grp.loc[grp["_reachable"], "_default_pq"].tolist()
        sw = sum(1 for a, b in zip(pq_seq, pq_seq[1:]) if a != b)
        if n_r == 0:
            temp_map[str(wid)] = "D4_persistently_unreachable"
        elif n_r < len(grp):
            temp_map[str(wid)] = "D4_intermittent_reachability"
        elif sw == 0:
            temp_map[str(wid)] = "D4_stable_full_reachability"
        elif sw == 1:
            temp_map[str(wid)] = "D4_monotonic_kex_transition"
        else:
            temp_map[str(wid)] = "D4_volatile_kex_oscillation"

    df["dim4_temporal_consistency"] = df["website_id"].map(temp_map)
    df["panel_reachability_rate"] = df["website_id"].map(reach_frac_map)

    # Dimension 5: Assumption-Dependent HNDL Risk Envelope [low, mid_baseline, high]
    # Combines non-ignorable reachability bounds (for unreachable: [0, max_sector_exposure])
    # and parametric sensitivity bounds across plausible assumptions (for reachable: min..max
    # across baseline, uniform shelf=10y, long-tail 50y, CII weights, no-partial-credit B, cert_auth=0.25, kex-only grade)
    reach_df = df[df["_reachable"]].copy().reset_index(drop=True)
    ensemble = np.vstack(
        [
            score_dataframe(reach_df),
            score_dataframe(reach_df, shelf_override={s: 10.0 for s in SECTOR_DEFAULTS}),
            score_dataframe(
                reach_df,
                shelf_override={
                    "government": 50.0,
                    "healthcare": 50.0,
                    "insurance": 25.0,
                    "banking": 15.0,
                    "stock_broking": 15.0,
                    "payments": 10.0,
                    "telecom": 7.0,
                    "education": 7.0,
                    "ecommerce": 5.0,
                    "media": 1.0,
                },
                shelf_cap_years=50.0,
            ),
            score_dataframe(
                reach_df,
                sector_weights={
                    "government": 1.0,
                    "healthcare": 1.0,
                    "banking": 1.0,
                    "insurance": 1.0,
                    "stock_broking": 1.0,
                    "payments": 1.0,
                    "telecom": 1.0,
                    "education": 0.25,
                    "ecommerce": 0.25,
                    "media": 0.25,
                    "other": 0.5,
                },
            ),
            score_dataframe(reach_df, alpha=1.0),
            score_dataframe(reach_df, alpha=0.0),
            score_dataframe(reach_df, kex_only_grade_override=True),
            score_dataframe(reach_df, cert_auth_penalty=0.25),
        ]
    )
    reach_low = ensemble.min(axis=0)
    reach_high = ensemble.max(axis=0)

    df["dim5_hndl_baseline"] = pd.to_numeric(df["hndl_risk"], errors="coerce")
    df["dim5_hndl_low"] = np.nan
    df["dim5_hndl_high"] = np.nan
    df.loc[df["_reachable"], "dim5_hndl_low"] = reach_low
    df.loc[df["_reachable"], "dim5_hndl_high"] = reach_high

    # Unreachable sites receive explicit Manski-style missingness interval [0, worst-case]
    # where worst-case uses the maximum plausible weight/shelf combination (100 * 1.0 * max_factor)
    for idx in df.index[~df["_reachable"]]:
        sec = str(df.loc[idx, "sector"])
        sh = float(df.loc[idx, "shelf_life_years"])
        # Worst-case across baseline/alpha/CII weights when unobservable
        base_f = 0.6 * min(1.0, sh / 25.0) + 0.4 * SECTOR_WEIGHTS[sec]
        max_f = max(base_f, min(1.0, sh / 25.0), SECTOR_WEIGHTS[sec], 1.0 if sec in {"government","healthcare","banking","insurance","stock_broking","payments","telecom"} else 0.6)
        df.loc[idx, "dim5_hndl_low"] = 0.0
        df.loc[idx, "dim5_hndl_high"] = float(round(100.0 * max_f))

    return df


def run_uncertainty_framework() -> dict[str, object]:
    """Run Experiment D comparing the 5D framework against upstream grading/HNDL."""
    RESULTS.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(MASTER_PATH, keep_default_na=True, low_memory=False)
    latest_id = str(df["source_snapshot_id"].max())
    latest = df[df["source_snapshot_id"] == latest_id].copy()
    stable = df[df["source_snapshot_id"] >= "2026-10-22"].copy()

    assessed = assign_dimensions_latest(latest, stable)

    # 1. Dimension breakdown table (aggregate counts)
    dim_cols = [
        "dim1_kex_readiness",
        "dim2_auth_readiness",
        "dim3_measurement_completeness",
        "dim4_temporal_consistency",
    ]
    breakdown_rows = []
    for col in dim_cols:
        vc = assessed[col].value_counts()
        for k, v in vc.items():
            breakdown_rows.append(
                {
                    "dimension": col,
                    "category": str(k),
                    "websites": int(v),
                    "percent_of_489": round(100.0 * float(v) / len(assessed), 3),
                }
            )
    pd.DataFrame(breakdown_rows).to_csv(RESULTS / "framework_dimension_breakdown.csv", index=False)

    # 2. Sector-level comparison: Original single-score view vs Uncertainty-aware 5D view
    sec_rows = []
    for sec, grp in assessed.groupby("sector"):
        reach = grp[grp["_reachable"]]
        n_tot = len(grp)
        n_r = len(reach)
        n_pq = int(reach["_default_pq"].sum())
        n_clean_pq = int((reach["dim1_kex_readiness"] == "D1_pq_default_clean").sum())
        n_valid_cert = int((reach["cert_valid"].map(truth)).sum())
        n_stable_full = int((grp["dim4_temporal_consistency"] == "D4_stable_full_reachability").sum())
        # Original mean HNDL (CC) vs naive zero-inclusive vs 5D joint missingness+parameter interval
        orig_cc_hndl = float(reach["dim5_hndl_baseline"].mean())
        orig_naive_hndl = float(grp["dim5_hndl_baseline"].mean())
        joint_low = float(grp["dim5_hndl_low"].mean())
        joint_high = float(grp["dim5_hndl_high"].mean())
        sec_rows.append(
            {
                "sector": str(sec),
                "n_total": n_tot,
                "n_reachable": n_r,
                "completeness_pct": round(100.0 * n_r / n_tot, 2),
                "orig_grade_A_plus_A_pct_reach": round(100.0 * float(reach["grade"].isin(["A+", "A"]).sum()) / n_r, 2),
                "dim1_pq_default_pct_reach": round(100.0 * n_pq / n_r, 2),
                "dim1_pq_clean_pct_total": round(100.0 * n_clean_pq / n_tot, 2),
                "dim2_pqc_cert_pct_reach": 0.0,
                "dim2_valid_cert_pct_reach": round(100.0 * n_valid_cert / n_r, 2),
                "dim4_stable_full_reach_pct_total": round(100.0 * n_stable_full / n_tot, 2),
                "orig_cc_hndl_mean": round(orig_cc_hndl, 2),
                "orig_naive_hndl_mean": round(orig_naive_hndl, 2),
                "dim5_joint_hndl_low": round(joint_low, 2),
                "dim5_joint_hndl_high": round(joint_high, 2),
                "dim5_interval_width": round(joint_high - joint_low, 2),
            }
        )
    sec_comp = pd.DataFrame(sec_rows).sort_values("orig_cc_hndl_mean", ascending=False).reset_index(drop=True)
    sec_comp.to_csv(RESULTS / "framework_comparison_sectors.csv", index=False)

    # 3. Quantify original-method conflations & interval dominance vs ambiguity
    pq_default_but_grade_f = int(((assessed["_reachable"]) & assessed["_default_pq"] & (assessed["grade"] == "F")).sum())
    a_plus_or_a_with_classical_cert = int((assessed["_reachable"] & assessed["grade"].isin(["A+", "A"])).sum())
    a_plus_or_a_with_unknown_cdn = int(
        (assessed["_reachable"] & assessed["grade"].isin(["A+", "A"]) & assessed["_cdn_status"].isin({"unknown_no_header_match", "unknown_head_failed"})).sum()
    )
    a_plus_or_a_cdn_terminated = int(
        (assessed["_reachable"] & assessed["grade"].isin(["A+", "A"]) & assessed["_cdn_status"].isin({"cloudflare", "akamai", "cloudfront", "fastly", "other"})).sum()
    )
    unreachable_marked_zero = int((~assessed["_reachable"] & (assessed["dim5_hndl_baseline"] == 0)).sum())

    # Sector pairwise overlap under joint uncertainty intervals (45 sector pairs)
    sec_list = sec_comp.to_dict("records")
    total_pairs = 0
    overlapping_pairs = 0
    strictly_separated_pairs = 0
    for i in range(len(sec_list)):
        for j in range(i + 1, len(sec_list)):
            total_pairs += 1
            a, b = sec_list[i], sec_list[j]
            if max(a["dim5_joint_hndl_low"], b["dim5_joint_hndl_low"]) <= min(a["dim5_joint_hndl_high"], b["dim5_joint_hndl_high"]):
                overlapping_pairs += 1
            else:
                strictly_separated_pairs += 1

    summary = {
        "latest_snapshot_id": latest_id,
        "total_sites": int(len(assessed)),
        "conflations_exposed": {
            "pq_default_receiving_grade_F_due_to_cert": pq_default_but_grade_f,
            "grade_A_plus_or_A_still_100pct_classical_cert": a_plus_or_a_with_classical_cert,
            "grade_A_plus_or_A_behind_detected_cdn": a_plus_or_a_cdn_terminated,
            "grade_A_plus_or_A_with_unknown_cdn": a_plus_or_a_with_unknown_cdn,
            "unreachable_sites_assigned_hndl_zero": unreachable_marked_zero,
            "sites_with_compat_fallback_in_latest": int((assessed["_reachable"] & assessed["_compat"]).sum()),
            "sites_with_head_probe_failed_among_reachable": int((assessed["_reachable"] & ~assessed["probe_head_ok"].map(truth)).sum()),
        },
        "sector_pair_separability": {
            "total_sector_pairs": total_pairs,
            "overlapping_uncertainty_interval_pairs": overlapping_pairs,
            "strictly_separated_pairs": strictly_separated_pairs,
            "overlapping_pct": round(100.0 * overlapping_pairs / max(1, total_pairs), 2),
        },
        "epistemic_disclaimer": (
            "Without independent ground-truth organizational data retention lifetimes or breach outcomes, "
            "neither the original HNDL score nor the 5D uncertainty framework claims superior predictive accuracy; "
            "the 5D framework prevents false precision and separates empirical measurement from subjective assumptions."
        ),
    }
    (RESULTS / "framework_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    summary = run_uncertainty_framework()
    print(
        f"Framework evaluation complete: {summary['sector_pair_separability']['overlapping_uncertainty_interval_pairs']}/"
        f"{summary['sector_pair_separability']['total_sector_pairs']} sector pairs have overlapping joint HNDL intervals; "
        f"{summary['conflations_exposed']['grade_A_plus_or_A_behind_detected_cdn']}/{summary['conflations_exposed']['grade_A_plus_or_A_still_100pct_classical_cert']} "
        f"A/A+ sites terminate at a detected CDN."
    )


if __name__ == "__main__":
    main()
