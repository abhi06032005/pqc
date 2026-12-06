"""Experiment A: Missing measurement uncertainty and Manski bounds analysis."""
from __future__ import annotations

import json

import numpy as np
import pandas as pd
from scipy.stats import MonteCarloMethod, binomtest, chi2, chi2_contingency, fisher_exact

from scripts.common import (
    MASTER_PATH,
    PQ_GROUPS,
    RESULTS,
    SECTOR_DEFAULTS,
    SECTOR_WEIGHTS,
    compute_hndl_from_params,
    truth,
)

RNG_SEED = 20261206
BOOTSTRAP_REPS = 2000
MC_CONTINGENCY_RESAMPLES = 100000


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """Return Wilson score 95% sampling confidence interval (in %) under MCAR/random sampling."""
    if n <= 0:
        return (float("nan"), float("nan"))
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = z * np.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n) / denom
    return (100.0 * max(0.0, center - half), 100.0 * min(1.0, center + half))


def bootstrap_mean_ci(values: np.ndarray, reps: int = BOOTSTRAP_REPS, seed: int = RNG_SEED) -> tuple[float, float]:
    """Return percentile 95% site-level bootstrap confidence interval for the mean."""
    if len(values) == 0:
        return (float("nan"), float("nan"))
    if len(values) == 1 or np.all(values == values[0]):
        v = float(values[0])
        return (v, v)
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(values), size=(reps, len(values)))
    means = values[idx].mean(axis=1)
    lo, hi = np.percentile(means, [2.5, 97.5])
    return (float(lo), float(hi))


def cochran_q_test(binary_matrix: np.ndarray) -> tuple[float, int, float]:
    """Compute Cochran's Q test for repeated binary measurements across k snapshots."""
    k = binary_matrix.shape[1]
    t_j = binary_matrix.sum(axis=0)
    l_i = binary_matrix.sum(axis=1)
    denom = float(k * l_i.sum() - np.sum(l_i ** 2))
    if denom <= 0.0:
        return (0.0, k - 1, 1.0)
    q_stat = float((k - 1) * k * np.sum((t_j - t_j.mean()) ** 2) / denom)
    p_val = float(chi2.sf(q_stat, df=k - 1))
    return (q_stat, k - 1, p_val)


def _row_worst_case_hndl(row: pd.Series) -> int:
    """Compute worst-case HNDL exposure=1.0 upper bound for an unobserved host."""
    sector = str(row["sector"])
    raw_shelf = row.get("shelf_life_years")
    shelf = float(raw_shelf) if pd.notna(raw_shelf) else float(SECTOR_DEFAULTS.get(sector, 10))
    return compute_hndl_from_params(
        grade="C",
        sector=sector,
        shelf_life_years=shelf,
        sector_weights=SECTOR_WEIGHTS,
    )


def summarize_group(group: pd.DataFrame, group_name: str, id_col: str) -> dict[str, object]:
    """Compute all 4 missingness regimes (CC, naive zero-risk encoding, explicit unknown, Manski bounds)."""
    n_total = len(group)
    reach_mask = group["_reachable"]
    n_reach = int(reach_mask.sum())
    n_unreach = n_total - n_reach
    n_pq = int((reach_mask & group["_default_pq"]).sum())
    n_non_pq_reach = n_reach - n_pq

    hndl_obs = pd.to_numeric(group.loc[reach_mask, "hndl_risk"], errors="coerce").to_numpy(dtype=float)
    hndl_all_naive = pd.to_numeric(group["hndl_risk"], errors="coerce").to_numpy(dtype=float)
    worst_unreach_hndl = group.loc[~reach_mask].apply(_row_worst_case_hndl, axis=1).to_numpy(dtype=float)
    hndl_worst_all = np.concatenate([hndl_obs, worst_unreach_hndl]) if n_unreach > 0 else hndl_obs

    cc_pq_pct = 100.0 * n_pq / n_reach if n_reach else float("nan")
    cc_pq_ci_lo, cc_pq_ci_hi = wilson_ci(n_pq, n_reach)
    cc_hndl_mean = float(hndl_obs.mean()) if n_reach else float("nan")
    cc_hndl_lo, cc_hndl_hi = bootstrap_mean_ci(hndl_obs)

    # Naive secondary misuse: treating upstream hndlRisk=0 encoding for unreachable rows as observed zero risk
    naive_zero_hndl_mean = float(hndl_all_naive.mean()) if n_total else float("nan")
    naive_zero_risk_count = int((hndl_all_naive == 0).sum())
    naive_zero_risk_pct_total = 100.0 * naive_zero_risk_count / n_total if n_total else float("nan")
    true_reach_zero_risk_count = int((hndl_obs == 0).sum())
    true_reach_zero_risk_pct_total = 100.0 * true_reach_zero_risk_count / n_total if n_total else float("nan")

    explicit_pq_pct = 100.0 * n_pq / n_total if n_total else float("nan")
    explicit_non_pq_pct = 100.0 * n_non_pq_reach / n_total if n_total else float("nan")
    explicit_unknown_pct = 100.0 * n_unreach / n_total if n_total else float("nan")

    # Manski worst/best-case nonparametric identification bounds (valid under both MAR and MNAR)
    manski_pq_low = explicit_pq_pct
    manski_pq_high = 100.0 * (n_pq + n_unreach) / n_total if n_total else float("nan")
    manski_pq_width = manski_pq_high - manski_pq_low

    manski_hndl_low = naive_zero_hndl_mean
    manski_hndl_high = float(hndl_worst_all.mean()) if n_total else float("nan")
    manski_hndl_width = manski_hndl_high - manski_hndl_low

    return {
        id_col: group_name,
        "n_total": n_total,
        "n_reachable": n_reach,
        "n_unreachable": n_unreach,
        "unreachable_pct": round(explicit_unknown_pct, 3),
        "n_default_pq": n_pq,
        "cc_pq_pct": round(cc_pq_pct, 3),
        "cc_pq_ci95_low": round(cc_pq_ci_lo, 3),
        "cc_pq_ci95_high": round(cc_pq_ci_hi, 3),
        "explicit_pq_pct": round(explicit_pq_pct, 3),
        "explicit_non_pq_pct": round(explicit_non_pq_pct, 3),
        "manski_pq_low": round(manski_pq_low, 3),
        "manski_pq_high": round(manski_pq_high, 3),
        "manski_pq_width_pp": round(manski_pq_width, 3),
        "cc_hndl_mean": round(cc_hndl_mean, 3),
        "cc_hndl_ci95_low": round(cc_hndl_lo, 3),
        "cc_hndl_ci95_high": round(cc_hndl_hi, 3),
        "naive_zero_hndl_mean": round(naive_zero_hndl_mean, 3),
        "naive_vs_cc_hndl_bias": round(naive_zero_hndl_mean - cc_hndl_mean, 3),
        "manski_hndl_low": round(manski_hndl_low, 3),
        "manski_hndl_high": round(manski_hndl_high, 3),
        "manski_hndl_width": round(manski_hndl_width, 3),
        "true_reachable_zero_hndl_pct_total": round(true_reach_zero_risk_pct_total, 3),
        "naive_zero_hndl_pct_total": round(naive_zero_risk_pct_total, 3),
        "naive_zero_inflation_pp": round(naive_zero_risk_pct_total - true_reach_zero_risk_pct_total, 3),
    }


def run_missingness_analysis() -> dict[str, object]:
    """Run Experiment A across all 8 snapshots and 10 sectors with exact/repeated-measures tests."""
    RESULTS.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(MASTER_PATH, keep_default_na=True, low_memory=False)
    df["_reachable"] = df["reachable"].map(truth)
    df["_default_pq"] = df["tls_default_group"].isin(PQ_GROUPS)

    snap_rows = []
    for sid, grp in df.groupby("source_snapshot_id", sort=False):
        row = summarize_group(grp, str(sid), "source_snapshot_id")
        row["measurement_timestamp"] = str(grp["measurement_timestamp"].iloc[0])
        snap_rows.append(row)
    snap_df = pd.DataFrame(snap_rows).sort_values("measurement_timestamp").reset_index(drop=True)
    snap_df.to_csv(RESULTS / "missingness_snapshot_comparison.csv", index=False)

    latest_id = str(snap_df.iloc[-1]["source_snapshot_id"])
    latest = df[df["source_snapshot_id"] == latest_id].copy()
    sec_rows = []
    for sec, grp in latest.groupby("sector"):
        sec_rows.append(summarize_group(grp, str(sec), "sector"))
    sec_df = pd.DataFrame(sec_rows).sort_values("cc_hndl_mean", ascending=False).reset_index(drop=True)
    sec_df.to_csv(RESULTS / "missingness_sector_comparison.csv", index=False)

    # 1. Sector missingness test (Monte Carlo exact test because 7/20 expected cells < 5)
    ct_sec = pd.crosstab(latest["sector"], latest["_reachable"])
    res_asym = chi2_contingency(ct_sec, correction=False)
    cells_below_5 = int((res_asym.expected_freq < 5).sum())
    min_expected = float(res_asym.expected_freq.min())
    res_mc = chi2_contingency(
        ct_sec,
        correction=False,
        method=MonteCarloMethod(n_resamples=MC_CONTINGENCY_RESAMPLES, rng=np.random.default_rng(RNG_SEED)),
    )

    # 2. Longitudinal missingness on the 489-site closed panel (S2..S8) using Cochran's Q (repeated binary)
    stable = df[df["source_snapshot_id"] >= "2026-10-22"].copy()
    ordered_stable_sids = (
        stable[["source_snapshot_id", "measurement_timestamp"]]
        .drop_duplicates()
        .sort_values("measurement_timestamp")["source_snapshot_id"]
        .tolist()
    )
    reach_matrix = (
        stable.pivot(index="website_id", columns="source_snapshot_id", values="_reachable")
        .reindex(columns=ordered_stable_sids)
        .to_numpy(dtype=float)
    )
    cochran_q, cochran_df, cochran_p = cochran_q_test(reach_matrix)

    # Exact McNemar paired reachability test S2 -> S3
    s2_r = reach_matrix[:, 0].astype(bool)
    s3_r = reach_matrix[:, 1].astype(bool)
    s2_to_s3_drop = int((s2_r & ~s3_r).sum())
    s2_to_s3_gain = int((~s2_r & s3_r).sum())
    s2_to_s3_mcnemar_p = float(binomtest(min(s2_to_s3_drop, s2_to_s3_gain), s2_to_s3_drop + s2_to_s3_gain, 0.5).pvalue)

    # 3. Pairwise Manski bound overlap across sectors
    pq_overlap_pairs = 0
    hndl_overlap_pairs = 0
    total_sector_pairs = 0
    sectors_list = sec_df.to_dict("records")
    for i in range(len(sectors_list)):
        for j in range(i + 1, len(sectors_list)):
            total_sector_pairs += 1
            a, b = sectors_list[i], sectors_list[j]
            if max(a["manski_pq_low"], b["manski_pq_low"]) <= min(a["manski_pq_high"], b["manski_pq_high"]):
                pq_overlap_pairs += 1
            if max(a["manski_hndl_low"], b["manski_hndl_low"]) <= min(a["manski_hndl_high"], b["manski_hndl_high"]):
                hndl_overlap_pairs += 1

    s2 = snap_df[snap_df["source_snapshot_id"] == "2026-10-22"].iloc[0]
    s3 = snap_df[snap_df["source_snapshot_id"] == "2026-10-26"].iloc[0]
    s8 = snap_df[snap_df["source_snapshot_id"] == latest_id].iloc[0]
    s2_vs_s8_manski_overlap = bool(max(s2["manski_pq_low"], s8["manski_pq_low"]) <= min(s2["manski_pq_high"], s8["manski_pq_high"]))
    s2_vs_s3_manski_overlap = bool(max(s2["manski_pq_low"], s3["manski_pq_low"]) <= min(s2["manski_pq_high"], s3["manski_pq_high"]))

    # 4. Differential S2->S3 attrition by observed S2 baseline posture (tests MCAR rejection, not MAR vs MNAR)
    s2_df = df[df["source_snapshot_id"] == "2026-10-22"].set_index("website_id")
    s3_df = df[df["source_snapshot_id"] == "2026-10-26"].set_index("website_id")
    s2_reach = s2_df[s2_df["_reachable"]].copy()
    s2_reach["dropped_in_s3"] = ~s3_df.loc[s2_reach.index, "_reachable"]
    ct_attr = pd.crosstab(s2_reach["_default_pq"], s2_reach["dropped_in_s3"])
    attr_or, attr_fisher_p = fisher_exact(ct_attr)
    pq_drop_rate = float(100.0 * s2_reach.loc[s2_reach["_default_pq"], "dropped_in_s3"].mean())
    nonpq_drop_rate = float(100.0 * s2_reach.loc[~s2_reach["_default_pq"], "dropped_in_s3"].mean())

    # 5. Sector-stratified IPW sensitivity estimate (valid only under MAR conditional on sector)
    latest_reach = latest[latest["_reachable"]].copy()
    sec_reach_rates = latest.groupby("sector")["_reachable"].mean().to_dict()
    latest_reach["_ipw"] = 1.0 / latest_reach["sector"].map(sec_reach_rates)
    ipw_pq_pct = float(100.0 * np.average(latest_reach["_default_pq"].astype(float), weights=latest_reach["_ipw"]))
    ipw_hndl_mean = float(np.average(pd.to_numeric(latest_reach["hndl_risk"], errors="coerce"), weights=latest_reach["_ipw"]))

    summary = {
        "latest_snapshot_id": latest_id,
        "overall_observations": int(len(df)),
        "overall_unreachable": int((~df["_reachable"]).sum()),
        "overall_unreachable_pct": round(100.0 * float((~df["_reachable"]).mean()), 3),
        "latest_cc_pq_pct": float(s8["cc_pq_pct"]),
        "latest_manski_pq_bounds": [float(s8["manski_pq_low"]), float(s8["manski_pq_high"])],
        "latest_cc_hndl_mean": float(s8["cc_hndl_mean"]),
        "latest_naive_zero_hndl_mean": float(s8["naive_zero_hndl_mean"]),
        "latest_manski_hndl_bounds": [float(s8["manski_hndl_low"]), float(s8["manski_hndl_high"])],
        "latest_ipw_sector_adjusted_pq_pct": round(ipw_pq_pct, 3),
        "latest_ipw_sector_adjusted_hndl_mean": round(ipw_hndl_mean, 3),
        "sector_missingness_chi2": round(float(res_asym.statistic), 3),
        "sector_missingness_cells_expected_lt_5": cells_below_5,
        "sector_missingness_total_cells": int(res_asym.expected_freq.size),
        "sector_missingness_min_expected_cell": round(min_expected, 3),
        "sector_missingness_mc_exact_resamples": MC_CONTINGENCY_RESAMPLES,
        "sector_missingness_mc_exact_pvalue": float(res_mc.pvalue),
        "longitudinal_cochran_q_stable_7": round(cochran_q, 3),
        "longitudinal_cochran_q_dof": cochran_df,
        "longitudinal_cochran_q_pvalue": cochran_p,
        "s2_to_s3_mcnemar_reachability_dropped": s2_to_s3_drop,
        "s2_to_s3_mcnemar_reachability_gained": s2_to_s3_gain,
        "s2_to_s3_mcnemar_reachability_pvalue": s2_to_s3_mcnemar_p,
        "s2_to_s3_attrition_among_s2_pq_pct": round(pq_drop_rate, 3),
        "s2_to_s3_attrition_among_s2_classical_pct": round(nonpq_drop_rate, 3),
        "s2_to_s3_attrition_fisher_odds_ratio": round(float(attr_or), 4),
        "s2_to_s3_attrition_fisher_pvalue": float(attr_fisher_p),
        "s2_to_s3_cc_jump_pp": round(float(s3["cc_pq_pct"] - s2["cc_pq_pct"]), 3),
        "s2_vs_s3_manski_pq_overlap": s2_vs_s3_manski_overlap,
        "s2_vs_s8_manski_pq_overlap": s2_vs_s8_manski_overlap,
        "sector_pairs_total": total_sector_pairs,
        "sector_pairs_with_overlapping_manski_pq_bounds": pq_overlap_pairs,
        "sector_pairs_with_overlapping_manski_hndl_bounds": hndl_overlap_pairs,
        "max_sector_manski_pq_width_pp": float(sec_df["manski_pq_width_pp"].max()),
        "max_sector_naive_zero_inflation_pp": float(sec_df["naive_zero_inflation_pp"].max()),
        "missingness_mechanism_note": (
            "Rejection of MCAR via sector exact test and Fisher differential attrition establishes that missingness "
            "depends on observed sector and prior TLS posture (incompatible with MCAR), but observed data alone cannot "
            "distinguish MAR from MNAR (Little & Rubin, 2019). Manski bounds are reported because they hold without either assumption."
        ),
    }
    (RESULTS / "missingness_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    summary = run_missingness_analysis()
    print(
        f"Missingness analysis complete: latest CC PQ={summary['latest_cc_pq_pct']}%, "
        f"Manski={summary['latest_manski_pq_bounds']}, "
        f"sector MC exact p={summary['sector_missingness_mc_exact_pvalue']:.3e}, "
        f"Cochran Q={summary['longitudinal_cochran_q_stable_7']} (p={summary['longitudinal_cochran_q_pvalue']:.3e})."
    )


if __name__ == "__main__":
    main()
