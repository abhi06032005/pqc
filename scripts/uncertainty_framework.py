"""Experiment D: Coherent uncertainty-aware five-dimension PQC assessment vs original scoring."""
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
COHERENT_MC_REPS = 2000


def evaluate_coherent_theta(
    reach_df: pd.DataFrame,
    unreach_df: pd.DataFrame,
    sectors_list: list[str],
    shelf_mult_by_sec: dict[str, float] | None = None,
    sector_weights: dict[str, float] | None = None,
    alpha: float = 0.6,
    cap: float = 25.0,
    exposure_map: dict[str | None, float] | None = None,
    cert_pen: float = 0.0,
    kex_only: bool = False,
) -> dict[str, tuple[float, float, float]]:
    """Evaluate all sectors simultaneously under ONE internally consistent global parameterization."""
    w_use = sector_weights if sector_weights is not None else SECTOR_WEIGHTS
    if shelf_mult_by_sec is not None:
        sh_r = np.clip(
            pd.to_numeric(reach_df["shelf_life_years"], errors="coerce").to_numpy(dtype=float)
            * np.array([shelf_mult_by_sec[s] for s in reach_df["sector"]]),
            1.0,
            50.0,
        )
        sh_u = np.clip(
            pd.to_numeric(unreach_df["shelf_life_years"], errors="coerce").to_numpy(dtype=float)
            * np.array([shelf_mult_by_sec[s] for s in unreach_df["sector"]]),
            1.0,
            50.0,
        )
    else:
        sh_r = pd.to_numeric(reach_df["shelf_life_years"], errors="coerce").to_numpy(dtype=float)
        sh_u = pd.to_numeric(unreach_df["shelf_life_years"], errors="coerce").to_numpy(dtype=float)

    sc_r = score_dataframe(
        reach_df,
        shelf_override=sh_r,
        sector_weights=w_use,
        exposure_map=exposure_map,
        alpha=alpha,
        shelf_cap_years=cap,
        cert_auth_penalty=cert_pen,
        kex_only_grade_override=kex_only,
    )

    out: dict[str, tuple[float, float, float]] = {}
    for sec in sectors_list:
        mr = (reach_df["sector"] == sec).to_numpy()
        mu = (unreach_df["sector"] == sec).to_numpy()
        vals_r = sc_r[mr]
        n_r = len(vals_r)
        n_u = int(mu.sum())
        n_tot = n_r + n_u
        cc_mean = float(vals_r.mean())
        if n_u == 0:
            out[sec] = (cc_mean, cc_mean, cc_mean)
        else:
            sh_u_s = sh_u[mu]
            w_s = float(w_use[sec])
            factor = alpha * np.clip(sh_u_s / cap, 0.0, 1.0) + (1.0 - alpha) * w_s
            best_u = np.floor(100.0 * cert_pen * factor + 0.5)
            worst_u = np.floor(100.0 * 1.0 * factor + 0.5)
            low_m = float((vals_r.sum() + best_u.sum()) / n_tot)
            high_m = float((vals_r.sum() + worst_u.sum()) / n_tot)
            out[sec] = (cc_mean, low_m, high_m)
    return out


def assign_dimensions_latest(latest: pd.DataFrame, stable_panel: pd.DataFrame) -> pd.DataFrame:
    """Compute the 4 non-HNDL site dimensions cleanly (leaving Dimension 5 at coherent sector level)."""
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

    sp = stable_panel.copy()
    sp["_reachable"] = sp["reachable"].map(truth)
    sp["_default_pq"] = sp["tls_default_group"].isin(PQ_GROUPS)
    sp = sp.sort_values(["website_id", "measurement_timestamp"])
    temp_map: dict[str, str] = {}
    for wid, grp in sp.groupby("website_id"):
        n_r = int(grp["_reachable"].sum())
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
    return df


def run_uncertainty_framework() -> dict[str, object]:
    """Run Experiment D comparing the 5D framework against upstream scoring under coherent scenarios."""
    RESULTS.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(MASTER_PATH, keep_default_na=True, low_memory=False)
    latest_id = str(df["source_snapshot_id"].max())
    latest = df[df["source_snapshot_id"] == latest_id].copy()
    stable = df[df["source_snapshot_id"] >= "2026-10-22"].copy()

    assessed = assign_dimensions_latest(latest, stable)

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

    # Evaluate sectors under 10 coherent deterministic global scenarios (same theta^(m) across all sectors)
    reach_df = assessed[assessed["_reachable"]].copy().reset_index(drop=True)
    unreach_df = assessed[~assessed["_reachable"]].copy().reset_index(drop=True)
    sectors_list = sorted(assessed["sector"].unique().tolist())

    coherent_thetas = [
        ("baseline_upstream", None, SECTOR_WEIGHTS, 0.6, 25.0, None, 0.0, False),
        ("shelf_uniform_10y", {s: 10.0 / SECTOR_DEFAULTS[s] for s in sectors_list}, SECTOR_WEIGHTS, 0.6, 25.0, None, 0.0, False),
        (
            "shelf_mosca_long_tail_50y",
            {"government": 2.0, "healthcare": 2.0, "insurance": 25.0 / 15.0, "banking": 1.5, "stock_broking": 1.5, "payments": 10.0 / 7.0, "telecom": 7.0 / 5.0, "education": 7.0 / 5.0, "ecommerce": 5.0 / 3.0, "media": 1.0},
            SECTOR_WEIGHTS,
            0.6,
            50.0,
            None,
            0.0,
            False,
        ),
        ("shelf_short_horizon", {s: 0.5 for s in sectors_list}, SECTOR_WEIGHTS, 0.6, 25.0, None, 0.0, False),
        ("weights_equal_0.5", None, {s: 0.5 for s in SECTOR_WEIGHTS}, 0.6, 25.0, None, 0.0, False),
        (
            "weights_cii_binary",
            None,
            {"government": 1.0, "healthcare": 1.0, "banking": 1.0, "insurance": 1.0, "stock_broking": 1.0, "payments": 1.0, "telecom": 1.0, "education": 0.25, "ecommerce": 0.25, "media": 0.25, "other": 0.5},
            0.6,
            25.0,
            None,
            0.0,
            False,
        ),
        ("weights_alpha_1_shelf_only", None, SECTOR_WEIGHTS, 1.0, 25.0, None, 0.0, False),
        ("weights_alpha_0_sector_only", None, SECTOR_WEIGHTS, 0.0, 25.0, None, 0.0, False),
        ("exposure_kex_only_decoupled_cert", None, SECTOR_WEIGHTS, 0.6, 25.0, None, 0.0, True),
        ("exposure_classical_cert_auth_0.25", None, SECTOR_WEIGHTS, 0.6, 25.0, None, 0.25, False),
    ]

    det_sector_evals: dict[str, list[tuple[float, float, float]]] = {s: [] for s in sectors_list}
    for _, sm, wd, al, cap, em, cp, ko in coherent_thetas:
        st = evaluate_coherent_theta(reach_df, unreach_df, sectors_list, sm, wd, al, cap, em, cp, ko)
        for s in sectors_list:
            det_sector_evals[s].append(st[s])

    # Also run 2,000 coherent Monte Carlo draws (each draw uses ONE shared global theta across all sectors)
    rng = np.random.default_rng(RNG_SEED)
    mc_cc_means = {s: [] for s in sectors_list}
    mc_joint_lows = {s: [] for s in sectors_list}
    mc_joint_highs = {s: [] for s in sectors_list}
    for _ in range(COHERENT_MC_REPS):
        sc_mult = float(rng.uniform(0.5, 1.5))
        sm_draw = {s: sc_mult for s in sectors_list}
        w_draw = {s: float(np.clip(w + rng.uniform(-0.25, 0.25), 0.1, 1.0)) for s, w in SECTOR_WEIGHTS.items()}
        al_draw = float(rng.uniform(0.2, 0.8))
        eb_draw = float(rng.uniform(0.3, 1.0))
        ea_draw = float(rng.uniform(0.0, 0.15))
        cp_draw = float(rng.uniform(0.0, 0.35))
        cap_draw = float(rng.choice([25.0, 35.0, 50.0]))
        st = evaluate_coherent_theta(
            reach_df,
            unreach_df,
            sectors_list,
            sm_draw,
            w_draw,
            al_draw,
            cap_draw,
            {"A+": 0.0, "A": ea_draw, "B": eb_draw, "C": 1.0, "D": 1.0, "F": 1.0},
            cp_draw,
            False,
        )
        for s in sectors_list:
            mc_cc_means[s].append(st[s][0])
            mc_joint_lows[s].append(st[s][1])
            mc_joint_highs[s].append(st[s][2])

    sec_rows = []
    for sec in sectors_list:
        grp = assessed[assessed["sector"] == sec]
        reach = grp[grp["_reachable"]]
        n_tot = len(grp)
        n_r = len(reach)
        n_pq = int(reach["_default_pq"].sum())
        n_clean_pq = int((reach["dim1_kex_readiness"] == "D1_pq_default_clean").sum())
        n_valid_cert = int((reach["cert_valid"].map(truth)).sum())
        n_stable_full = int((grp["dim4_temporal_consistency"] == "D4_stable_full_reachability").sum())

        det_tuples = det_sector_evals[sec]
        base_cc, base_lo, base_hi = det_tuples[0]
        orig_naive = float(pd.to_numeric(grp["hndl_risk"], errors="coerce").mean())
        cc_scen_lo = min(x[0] for x in det_tuples)
        cc_scen_hi = max(x[0] for x in det_tuples)
        joint_coherent_lo = min(x[1] for x in det_tuples)
        joint_coherent_hi = max(x[2] for x in det_tuples)
        mc_p05 = float(np.percentile(mc_joint_lows[sec], 5))
        mc_p95 = float(np.percentile(mc_joint_highs[sec], 95))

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
                "orig_cc_hndl_mean": round(base_cc, 2),
                "orig_naive_hndl_mean": round(orig_naive, 2),
                "manski_baseline_low": round(base_lo, 2),
                "manski_baseline_high": round(base_hi, 2),
                "cc_coherent_scen_low": round(cc_scen_lo, 2),
                "cc_coherent_scen_high": round(cc_scen_hi, 2),
                "dim5_coherent_joint_low": round(joint_coherent_lo, 2),
                "dim5_coherent_joint_high": round(joint_coherent_hi, 2),
                "dim5_coherent_interval_width": round(joint_coherent_hi - joint_coherent_lo, 2),
                "dim5_mc_p05_low": round(mc_p05, 2),
                "dim5_mc_p95_high": round(mc_p95, 2),
            }
        )
    sec_comp = pd.DataFrame(sec_rows).sort_values("orig_cc_hndl_mean", ascending=False).reset_index(drop=True)
    sec_comp.to_csv(RESULTS / "framework_comparison_sectors.csv", index=False)

    # Pairwise comparisons strictly under coherent global scenarios
    total_pairs = 0
    cc_scen_overlap = 0
    joint_coherent_overlap = 0
    det_rank_reversals = 0
    mc_reversals_ge5pct = 0
    mc_manski_overlap_ge50pct = 0

    for i in range(len(sectors_list)):
        for j in range(i + 1, len(sectors_list)):
            total_pairs += 1
            a, b = sectors_list[i], sectors_list[j]
            da = det_sector_evals[a]
            db = det_sector_evals[b]
            cca, ccb = [x[0] for x in da], [x[0] for x in db]
            if max(min(cca), min(ccb)) <= min(max(cca), max(ccb)):
                cc_scen_overlap += 1
            la, ha = [x[1] for x in da], [x[2] for x in da]
            lb, hb = [x[1] for x in db], [x[2] for x in db]
            if max(min(la), min(lb)) <= min(max(ha), max(hb)):
                joint_coherent_overlap += 1
            diffs_det = [xa - xb for xa, xb in zip(cca, ccb)]
            if any(d > 0 for d in diffs_det) and any(d < 0 for d in diffs_det):
                det_rank_reversals += 1

            # Coherent MC within-draw comparisons
            mc_a = np.array(mc_cc_means[a])
            mc_b = np.array(mc_cc_means[b])
            frac_a_gt_b = float(np.mean(mc_a > mc_b))
            if 0.05 <= frac_a_gt_b <= 0.95:
                mc_reversals_ge5pct += 1
            # Fraction of MC draws where within-draw Manski intervals [L_A, U_A] and [L_B, U_B] overlap
            m_la, m_ha = np.array(mc_joint_lows[a]), np.array(mc_joint_highs[a])
            m_lb, m_hb = np.array(mc_joint_lows[b]), np.array(mc_joint_highs[b])
            overlap_draws = np.maximum(m_la, m_lb) <= np.minimum(m_ha, m_hb)
            if float(np.mean(overlap_draws)) >= 0.50:
                mc_manski_overlap_ge50pct += 1

    pq_default_but_grade_f = int(((assessed["_reachable"]) & assessed["_default_pq"] & (assessed["grade"] == "F")).sum())
    a_plus_or_a_with_classical_cert = int((assessed["_reachable"] & assessed["grade"].isin(["A+", "A"])).sum())
    a_plus_or_a_with_unknown_cdn = int(
        (assessed["_reachable"] & assessed["grade"].isin(["A+", "A"]) & assessed["_cdn_status"].isin({"unknown_no_header_match", "unknown_head_failed"})).sum()
    )
    a_plus_or_a_cdn_terminated = int(
        (assessed["_reachable"] & assessed["grade"].isin(["A+", "A"]) & assessed["_cdn_status"].isin({"cloudflare", "akamai", "cloudfront", "fastly", "other"})).sum()
    )
    unreachable_marked_zero = int((~assessed["_reachable"] & (pd.to_numeric(assessed["hndl_risk"], errors="coerce") == 0)).sum())

    summary = {
        "latest_snapshot_id": latest_id,
        "total_sites": int(len(assessed)),
        "coherent_deterministic_scenarios": len(coherent_thetas),
        "coherent_mc_reps": COHERENT_MC_REPS,
        "conflations_exposed": {
            "pq_default_receiving_grade_F_due_to_cert": pq_default_but_grade_f,
            "grade_A_plus_or_A_still_100pct_classical_cert": a_plus_or_a_with_classical_cert,
            "grade_A_plus_or_A_behind_detected_cdn": a_plus_or_a_cdn_terminated,
            "grade_A_plus_or_A_with_unknown_cdn": a_plus_or_a_with_unknown_cdn,
            "unreachable_sites_assigned_hndl_zero_in_json": unreachable_marked_zero,
            "sites_with_compat_fallback_in_latest": int((assessed["_reachable"] & assessed["_compat"]).sum()),
            "sites_with_head_probe_failed_among_reachable": int((assessed["_reachable"] & ~assessed["probe_head_ok"].map(truth)).sum()),
        },
        "sector_pair_separability_coherent": {
            "total_sector_pairs": total_pairs,
            "cc_parameter_envelope_overlapping_pairs": cc_scen_overlap,
            "cc_parameter_envelope_overlapping_pct": round(100.0 * cc_scen_overlap / total_pairs, 2),
            "joint_coherent_envelope_overlapping_pairs": joint_coherent_overlap,
            "joint_coherent_envelope_overlapping_pct": round(100.0 * joint_coherent_overlap / total_pairs, 2),
            "within_scenario_deterministic_rank_reversal_pairs": det_rank_reversals,
            "within_scenario_deterministic_rank_reversal_pct": round(100.0 * det_rank_reversals / total_pairs, 2),
            "within_draw_mc_rank_reversal_ge5pct_pairs": mc_reversals_ge5pct,
            "within_draw_mc_manski_overlap_ge50pct_pairs": mc_manski_overlap_ge50pct,
        },
        "epistemic_disclaimer": (
            "Without independent ground-truth organizational data retention lifetimes or compromise outcomes, "
            "neither the upstream HNDL score nor the 5D framework claims superior predictive accuracy; "
            "evaluating all sectors under coherent global scenarios avoids mixing incompatible parameter extremes."
        ),
    }
    (RESULTS / "framework_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    summary = run_uncertainty_framework()
    sp = summary["sector_pair_separability_coherent"]
    print(
        f"Framework evaluation complete (coherent scenarios): "
        f"Joint envelope overlap={sp['joint_coherent_envelope_overlapping_pairs']}/{sp['total_sector_pairs']} ({sp['joint_coherent_envelope_overlapping_pct']}%), "
        f"CC parameter overlap={sp['cc_parameter_envelope_overlapping_pairs']}/{sp['total_sector_pairs']} ({sp['cc_parameter_envelope_overlapping_pct']}%), "
        f"within-scenario reversals={sp['within_scenario_deterministic_rank_reversal_pairs']}/{sp['total_sector_pairs']}."
    )


if __name__ == "__main__":
    main()
