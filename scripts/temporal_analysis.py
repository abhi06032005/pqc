"""Experiment C: Temporal stability, cohort transitions, and provider-cluster dependence."""
from __future__ import annotations

import json

import numpy as np
import pandas as pd
from scipy.stats import binomtest, chi2_contingency

from scripts.common import (
    MASTER_PATH,
    PQ_GROUPS,
    RESULTS,
    classify_cdn_status,
    compat_fallback_used,
    truth,
)

RNG_SEED = 20261206
BOOT_REPS = 2000


def compute_icc_oneway(values: np.ndarray, clusters: np.ndarray) -> tuple[float, float, float]:
    """Compute one-way random-effects ICC(1), Kish design effect (DEFF), and effective N."""
    df_tmp = pd.DataFrame({"y": values, "c": clusters})
    stats = df_tmp.groupby("c")["y"].agg(["count", "mean"])
    k = len(stats)
    n = len(df_tmp)
    if k <= 1 or n <= k:
        return (0.0, 1.0, float(n))
    grand_mean = df_tmp["y"].mean()
    ss_between = float(np.sum(stats["count"] * (stats["mean"] - grand_mean) ** 2))
    ss_within = float(np.sum((df_tmp["y"] - df_tmp["c"].map(stats["mean"])) ** 2))
    ms_between = ss_between / (k - 1)
    ms_within = ss_within / (n - k)
    n0 = (n - float(np.sum(stats["count"] ** 2)) / n) / (k - 1)
    denom = ms_between + (n0 - 1.0) * ms_within
    icc = float(max(0.0, (ms_between - ms_within) / denom)) if denom > 0 else 0.0
    # Generalized Kish DEFF for unequal cluster sizes
    m_bar = n / k
    cv2 = float(np.var(stats["count"], ddof=0) / (m_bar ** 2)) if m_bar > 0 else 0.0
    deff = 1.0 + ((1.0 + cv2) * m_bar - 1.0) * icc
    n_eff = n / deff if deff > 0 else float(n)
    return (icc, deff, n_eff)


def cluster_robust_mean_se(values: np.ndarray, clusters: np.ndarray) -> tuple[float, float, float]:
    """Compute mean, naive SE, and Liang-Zeger / CR1 cluster-robust SE for cluster sums."""
    n = len(values)
    mean_val = float(np.mean(values))
    naive_se = float(np.std(values, ddof=1) / np.sqrt(n))
    df_tmp = pd.DataFrame({"r": values - mean_val, "c": clusters})
    g = df_tmp.groupby("c")["r"].sum().to_numpy(dtype=float)
    k = len(g)
    if k <= 1:
        return (mean_val, naive_se, float("nan"))
    # CR1 finite-cluster adjustment: k/(k-1) * (n-1)/(n-1)
    cr_var = (k / (k - 1.0)) * float(np.sum(g ** 2)) / (n ** 2)
    return (mean_val, naive_se, float(np.sqrt(cr_var)))


def ols_r2(y: np.ndarray, X_dummies: pd.DataFrame) -> float:
    """Compute R^2 (explained variance / BSS/TSS) of binary outcome on categorical indicators."""
    X = np.column_stack([np.ones(len(y)), X_dummies.to_numpy(dtype=float)])
    beta, *_ = np.linalg.lstsq(X, y, rcond=None)
    yhat = X @ beta
    tss = float(np.sum((y - y.mean()) ** 2))
    ess = float(np.sum((yhat - y.mean()) ** 2))
    return ess / tss if tss > 0 else 0.0


def run_temporal_analysis() -> dict[str, object]:
    """Run Experiment C across the 489-site stable cohort and output aggregate CSV/JSON files."""
    RESULTS.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(MASTER_PATH, keep_default_na=True, low_memory=False)
    df["_reachable"] = df["reachable"].map(truth)
    df["_default_pq"] = df["tls_default_group"].isin(PQ_GROUPS)
    df["_any_pq_sup"] = (
        df["tls_pq_x25519mlkem768"].map(truth)
        | df["tls_pq_secp256r1mlkem768"].map(truth)
        | df["tls_pq_secp384r1mlkem1024"].map(truth)
    )
    df["_compat"] = df.apply(compat_fallback_used, axis=1)
    df["_cert_valid"] = df["cert_valid"].map(truth)
    df["_legacy"] = df["tls_legacy_enabled"].map(truth)
    df["_cdn_status"] = df.apply(classify_cdn_status, axis=1)

    ordered_sids = (
        df[["source_snapshot_id", "measurement_timestamp"]]
        .drop_duplicates()
        .sort_values("measurement_timestamp")["source_snapshot_id"]
        .tolist()
    )
    stable_sids = ordered_sids[1:]  # S2 (2026-10-22) .. S8 (2026-11-30)
    stable = df[df["source_snapshot_id"].isin(stable_sids)].copy()
    stable["snap_order"] = stable["source_snapshot_id"].map({s: i for i, s in enumerate(stable_sids)})
    stable.sort_values(["website_id", "snap_order"], inplace=True)

    # 1. Step-by-step snapshot transition table across S2..S8
    step_rows = []
    by_snap = {sid: stable[stable["source_snapshot_id"] == sid].set_index("website_id") for sid in stable_sids}
    for i in range(1, len(stable_sids)):
        prev_id, curr_id = stable_sids[i - 1], stable_sids[i]
        prev, curr = by_snap[prev_id], by_snap[curr_id]
        r_prev, r_curr = prev["_reachable"], curr["_reachable"]
        both_r = r_prev & r_curr
        pq_up = int((both_r & ~prev["_default_pq"] & curr["_default_pq"]).sum())
        pq_down = int((both_r & prev["_default_pq"] & ~curr["_default_pq"]).sum())
        grade_changed = int((both_r & (prev["grade"] != curr["grade"])).sum())
        cert_flipped = int((both_r & (prev["_cert_valid"] != curr["_cert_valid"])).sum())
        legacy_flipped = int((both_r & (prev["_legacy"] != curr["_legacy"])).sum())
        step_rows.append(
            {
                "from_snapshot": prev_id,
                "to_snapshot": curr_id,
                "cohort_n": len(curr),
                "both_reachable": int(both_r.sum()),
                "became_unreachable": int((r_prev & ~r_curr).sum()),
                "became_reachable": int((~r_prev & r_curr).sum()),
                "remained_unreachable": int((~r_prev & ~r_curr).sum()),
                "pq_adopted_0_to_1": pq_up,
                "pq_regressed_1_to_0": pq_down,
                "net_pq_change_both_reachable": pq_up - pq_down,
                "grade_changed_both_reachable": grade_changed,
                "cert_validity_flipped": cert_flipped,
                "legacy_tls_flipped": legacy_flipped,
            }
        )
    step_df = pd.DataFrame(step_rows)
    step_df.to_csv(RESULTS / "temporal_transitions_by_snapshot.csv", index=False)

    # 2. Per-site trajectory classification across 7 stable snapshots (489 sites)
    site_records = []
    for wid, grp in stable.groupby("website_id"):
        r_seq = grp["_reachable"].tolist()
        n_reach = sum(r_seq)
        r_switches = sum(1 for a, b in zip(r_seq, r_seq[1:]) if a != b)
        if n_reach == 7:
            reach_cat = "always_reachable_7of7"
        elif n_reach == 0:
            reach_cat = "never_reachable_0of7"
        elif n_reach == 1:
            reach_cat = "single_snapshot_reachable_1of7"
        else:
            reach_cat = "intermittent_reachability_2to6"

        reach_grp = grp[grp["_reachable"]]
        pq_seq = reach_grp["_default_pq"].tolist()
        pq_switches = sum(1 for a, b in zip(pq_seq, pq_seq[1:]) if a != b)
        if n_reach <= 1:
            pq_cat = "insufficient_reachability_le1"
        elif all(pq_seq):
            pq_cat = "persistent_pq_default"
        elif not any(pq_seq):
            pq_cat = "never_pq_default"
        elif pq_switches == 1 and not pq_seq[0] and pq_seq[-1]:
            pq_cat = "monotonic_upward_adoption"
        elif pq_switches == 1 and pq_seq[0] and not pq_seq[-1]:
            pq_cat = "monotonic_downward_regression"
        else:
            pq_cat = "intermittent_oscillating_pq"

        grades_obs = reach_grp["grade"].tolist()
        grade_switches = sum(1 for a, b in zip(grades_obs, grades_obs[1:]) if a != b)
        unique_grades = len(set(grades_obs))
        if n_reach <= 1:
            grade_cat = "insufficient_reachability_le1"
        elif unique_grades == 1:
            grade_cat = "persistent_same_grade"
        else:
            # Classify driver of grade instability
            kex_changed = len(set(pq_seq)) > 1
            cert_changed = len(set(reach_grp["_cert_valid"].tolist())) > 1
            leg_changed = len(set(reach_grp["_legacy"].tolist())) > 1
            sup_changed = len(set(reach_grp["_any_pq_sup"].tolist())) > 1
            if kex_changed:
                grade_cat = "grade_changed_with_default_kex"
            elif cert_changed:
                grade_cat = "grade_changed_cert_validity_only"
            elif sup_changed:
                grade_cat = "grade_changed_probe_support_only"
            elif leg_changed:
                grade_cat = "grade_changed_legacy_tls_only"
            else:
                grade_cat = "grade_changed_other"

        # Edge provider mode among reachable scans (or unreachable)
        cdn_vals = reach_grp["_cdn_status"].tolist()
        cdn_mode = pd.Series(cdn_vals).mode().iloc[0] if cdn_vals else "unreachable"
        cdn_changed = len(set(cdn_vals)) > 1 if cdn_vals else False
        serv_vals = reach_grp["http_server"].fillna("").tolist()
        has_volt = "volt-adc" in serv_vals

        site_records.append(
            {
                "website_id": wid,
                "sector": grp["sector"].iloc[0],
                "n_reach": n_reach,
                "reach_switches": r_switches,
                "reach_category": reach_cat,
                "pq_switches": pq_switches,
                "pq_category": pq_cat,
                "grade_switches": grade_switches,
                "grade_category": grade_cat,
                "cdn_mode": cdn_mode,
                "cdn_changed": cdn_changed,
                "has_volt_adc": has_volt,
                "any_compat_fallback": bool(reach_grp["_compat"].any()),
                "s2_reachable": bool(r_seq[0]),
                "s8_reachable": bool(r_seq[-1]),
                "s2_pq": bool(grp["_default_pq"].iloc[0]),
                "s8_pq": bool(grp["_default_pq"].iloc[-1]),
            }
        )
    sites_df = pd.DataFrame(site_records)

    # Aggregate trajectory counts (no site IDs written)
    traj_rows = []
    for dim_name, col_name in [
        ("reachability_trajectory", "reach_category"),
        ("default_pq_trajectory", "pq_category"),
        ("grade_trajectory", "grade_category"),
    ]:
        vc = sites_df[col_name].value_counts()
        for k, v in vc.items():
            traj_rows.append(
                {
                    "dimension": dim_name,
                    "category": str(k),
                    "websites": int(v),
                    "percent_of_489": round(100.0 * float(v) / len(sites_df), 3),
                }
            )
    traj_df = pd.DataFrame(traj_rows)
    traj_df.to_csv(RESULTS / "temporal_cohort_trajectories.csv", index=False)

    # 3. Provider / CDN clustering on latest snapshot (2026-11-30)
    latest_id = stable_sids[-1]
    latest_reach = stable[(stable["source_snapshot_id"] == latest_id) & stable["_reachable"]].copy()
    cdn_cluster_df = (
        latest_reach.groupby("_cdn_status")
        .agg(
            reachable_sites=("website_id", "size"),
            default_pq_sites=("_default_pq", "sum"),
            any_pq_support_sites=("_any_pq_sup", "sum"),
            mean_hndl=("hndl_risk", "mean"),
        )
        .reset_index()
        .rename(columns={"_cdn_status": "http_cdn_status"})
    )
    cdn_cluster_df["default_pq_pct"] = (100.0 * cdn_cluster_df["default_pq_sites"] / cdn_cluster_df["reachable_sites"]).round(3)
    cdn_cluster_df["share_of_all_pq_sites_pct"] = (
        100.0 * cdn_cluster_df["default_pq_sites"] / max(1, int(latest_reach["_default_pq"].sum()))
    ).round(3)
    cdn_cluster_df["mean_hndl"] = cdn_cluster_df["mean_hndl"].round(3)
    cdn_cluster_df.sort_values("reachable_sites", ascending=False, inplace=True)
    cdn_cluster_df.to_csv(RESULTS / "temporal_cdn_clustering.csv", index=False)

    # Compute ICC, DEFF, N_eff, and CR1 cluster-robust SE for latest default PQ adoption
    y_pq = latest_reach["_default_pq"].astype(float).to_numpy()
    cdn_arr = latest_reach["_cdn_status"].to_numpy()
    issuer_arr = latest_reach["cert_issuer"].fillna("UNKNOWN").to_numpy()
    # Combined infrastructure cluster: known CDN stays as CDN, unknown split by server software family
    edge_cluster_arr = np.where(
        np.isin(cdn_arr, ["cloudflare", "akamai", "cloudfront", "fastly", "other"]),
        "cdn:" + cdn_arr.astype(str),
        "origin:" + latest_reach["http_server"].fillna("unknown_server").astype(str).str.split("/").str[0],
    )

    icc_cdn, deff_cdn, neff_cdn = compute_icc_oneway(y_pq, cdn_arr)
    icc_edge, deff_edge, neff_edge = compute_icc_oneway(y_pq, edge_cluster_arr)
    icc_iss, deff_iss, neff_iss = compute_icc_oneway(y_pq, issuer_arr)

    mean_pq, naive_se, cr_se_edge = cluster_robust_mean_se(y_pq, edge_cluster_arr)
    _, _, cr_se_cdn = cluster_robust_mean_se(y_pq, cdn_arr)

    # Explained variance (R^2) of sector vs CDN status vs combined
    r2_sector = ols_r2(y_pq, pd.get_dummies(latest_reach["sector"], drop_first=True))
    r2_cdn = ols_r2(y_pq, pd.get_dummies(latest_reach["_cdn_status"], drop_first=True))
    r2_both = ols_r2(
        y_pq,
        pd.concat(
            [
                pd.get_dummies(latest_reach["sector"], drop_first=True),
                pd.get_dummies(latest_reach["_cdn_status"], drop_first=True),
            ],
            axis=1,
        ),
    )

    # 4. Naive vs Cluster-Aware Paired Endpoint Test (S2 -> S8, matched doubly reachable = 442)
    matched_both = sites_df[sites_df["s2_reachable"] & sites_df["s8_reachable"]].copy()
    up_442 = int((~matched_both["s2_pq"] & matched_both["s8_pq"]).sum())
    down_442 = int((matched_both["s2_pq"] & ~matched_both["s8_pq"]).sum())
    disc_442 = up_442 + down_442
    naive_mcnemar_p = float(binomtest(max(up_442, down_442), disc_442, 0.5, alternative="two-sided").pvalue)

    # Cluster-bootstrap over edge clusters (latest edge_cluster_arr mapped to S2..S8 cohort)
    latest_edge_map = dict(zip(latest_reach["website_id"], edge_cluster_arr))
    matched_both["edge_cluster"] = matched_both["website_id"].map(latest_edge_map).fillna("origin:other")
    # Also note volt-adc contribution to upward switches
    volt_up = int((~matched_both["s2_pq"] & matched_both["s8_pq"] & matched_both["has_volt_adc"]).sum())
    non_volt_up = up_442 - volt_up
    non_volt_disc = non_volt_up + down_442
    non_volt_mcnemar_p = float(binomtest(max(non_volt_up, down_442), non_volt_disc, 0.5, alternative="two-sided").pvalue) if non_volt_disc else 1.0

    # Cluster bootstrap of delta_pq across 442 matched sites (resampling edge clusters)
    rng = np.random.default_rng(RNG_SEED)
    cluster_groups = [grp for _, grp in matched_both.groupby("edge_cluster")]
    n_clusters = len(cluster_groups)
    boot_deltas = []
    for _ in range(BOOT_REPS):
        sampled = [cluster_groups[idx] for idx in rng.integers(0, n_clusters, size=n_clusters)]
        sub = pd.concat(sampled, ignore_index=True)
        boot_deltas.append(float((sub["s8_pq"].astype(float) - sub["s2_pq"].astype(float)).mean() * 100.0))
    delta_pp = float((matched_both["s8_pq"].astype(float) - matched_both["s2_pq"].astype(float)).mean() * 100.0)
    delta_ci_cluster = [round(float(np.percentile(boot_deltas, 2.5)), 3), round(float(np.percentile(boot_deltas, 97.5)), 3)]

    # Site-level bootstrap for comparison
    diffs = (matched_both["s8_pq"].astype(float) - matched_both["s2_pq"].astype(float)).to_numpy() * 100.0
    site_boot_deltas = diffs[rng.integers(0, len(diffs), size=(BOOT_REPS, len(diffs)))].mean(axis=1)
    delta_ci_site = [round(float(np.percentile(site_boot_deltas, 2.5)), 3), round(float(np.percentile(site_boot_deltas, 97.5)), 3)]

    # Also evaluate S2->S8 Manski bounds on cohort-wide net change across ALL 489 sites
    # Among 47 sites not reachable at both endpoints:
    not_both = sites_df[~(sites_df["s2_reachable"] & sites_df["s8_reachable"])]
    s2_pq_all_489 = int((sites_df["s2_reachable"] & sites_df["s2_pq"]).sum())
    s8_pq_all_489 = int((sites_df["s8_reachable"] & sites_df["s8_pq"]).sum())

    summary = {
        "snapshot1_dropped": 81,
        "snapshot1_added": 75,
        "stable_cohort_sites": int(len(sites_df)),
        "stable_cohort_snapshots": len(stable_sids),
        "stable_cohort_observations": int(len(stable)),
        "reachability_trajectories": sites_df["reach_category"].value_counts().to_dict(),
        "default_pq_trajectories": sites_df["pq_category"].value_counts().to_dict(),
        "grade_trajectories": sites_df["grade_category"].value_counts().to_dict(),
        "sites_with_gt1_grade_while_reachable": int((sites_df["grade_category"] != "persistent_same_grade").sum() - int((sites_df["n_reach"] <= 1).sum())),
        "sites_changing_cdn_status": int(sites_df["cdn_changed"].sum()),
        "sites_using_compat_fallback_ever": int(sites_df["any_compat_fallback"].sum()),
        "intermittent_pq_sites": int((sites_df["pq_category"] == "intermittent_oscillating_pq").sum()),
        "intermittent_pq_all_other_cdn": bool(
            (sites_df.loc[sites_df["pq_category"] == "intermittent_oscillating_pq", "cdn_mode"] == "other").all()
        ),
        "volt_adc_upward_switches_of_28": volt_up,
        "latest_cdn_clustering": {
            "n_reachable": int(len(latest_reach)),
            "pq_pct": round(100.0 * mean_pq, 3),
            "naive_se_pct": round(100.0 * naive_se, 3),
            "icc_by_http_cdn_status": round(icc_cdn, 4),
            "deff_by_http_cdn_status": round(deff_cdn, 3),
            "n_eff_by_http_cdn_status": round(neff_cdn, 2),
            "cr1_se_by_http_cdn_status_pct": round(100.0 * cr_se_cdn, 3),
            "icc_by_edge_server_cluster": round(icc_edge, 4),
            "deff_by_edge_server_cluster": round(deff_edge, 3),
            "n_eff_by_edge_server_cluster": round(neff_edge, 2),
            "cr1_se_by_edge_server_cluster_pct": round(100.0 * cr_se_edge, 3),
            "icc_by_cert_issuer": round(icc_iss, 4),
            "deff_by_cert_issuer": round(deff_iss, 3),
            "r2_sector_only": round(r2_sector, 4),
            "r2_cdn_status_only": round(r2_cdn, 4),
            "r2_sector_plus_cdn": round(r2_both, 4),
        },
        "s2_to_s8_paired_analysis": {
            "matched_both_reachable": int(len(matched_both)),
            "not_both_reachable": int(len(not_both)),
            "pq_up": up_442,
            "pq_down": down_442,
            "net_gain_pp": round(delta_pp, 3),
            "site_bootstrap_ci95_pp": delta_ci_site,
            "edge_cluster_bootstrap_ci95_pp": delta_ci_cluster,
            "naive_exact_binomial_p": naive_mcnemar_p,
            "excluding_volt_adc_cluster_up": non_volt_up,
            "excluding_volt_adc_binomial_p": non_volt_mcnemar_p,
            "s2_observed_pq_count_of_489": s2_pq_all_489,
            "s8_observed_pq_count_of_489": s8_pq_all_489,
        },
    }
    (RESULTS / "temporal_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    summary = run_temporal_analysis()
    cl = summary["latest_cdn_clustering"]
    print(
        f"Temporal analysis complete: {summary['stable_cohort_sites']} cohort sites; "
        f"ICC(cdn)={cl['icc_by_http_cdn_status']}, DEFF={cl['deff_by_http_cdn_status']}, "
        f"R2(sector)={cl['r2_sector_only']} vs R2(cdn)={cl['r2_cdn_status_only']}."
    )


if __name__ == "__main__":
    main()
