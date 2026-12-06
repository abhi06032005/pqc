"""Experiment C: Temporal stability, cohort transitions, and provider-cluster dependence."""
from __future__ import annotations

import json

import numpy as np
import pandas as pd
from scipy.optimize import minimize
from scipy.stats import binomtest, t as student_t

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
SHARED_ORIGIN_BANNERS = {"volt-adc", "Google Frontend", "awselb/2.0"}


def compute_cluster_metrics(values: np.ndarray, clusters: np.ndarray) -> dict[str, float]:
    """Compute one-way ICC(1), generalized Kish DEFF, effective N, and CR1 SE with t-df."""
    df_tmp = pd.DataFrame({"y": values, "c": clusters})
    stats = df_tmp.groupby("c")["y"].agg(["count", "mean"])
    k = len(stats)
    n = len(df_tmp)
    mean_val = float(df_tmp["y"].mean())
    naive_se = float(np.std(values, ddof=1) / np.sqrt(n))
    if k <= 1 or n <= k:
        return {
            "k_clusters": float(k),
            "icc": 0.0,
            "deff": 1.0,
            "n_eff": float(n),
            "naive_se_pct": round(100.0 * naive_se, 3),
            "cr1_se_pct": round(100.0 * naive_se, 3),
            "ci95_t_low_pct": round(100.0 * mean_val, 3),
            "ci95_t_high_pct": round(100.0 * mean_val, 3),
        }

    ss_between = float(np.sum(stats["count"] * (stats["mean"] - mean_val) ** 2))
    ss_within = float(np.sum((df_tmp["y"] - df_tmp["c"].map(stats["mean"])) ** 2))
    ms_between = ss_between / (k - 1)
    ms_within = ss_within / (n - k)
    n0 = (n - float(np.sum(stats["count"] ** 2)) / n) / (k - 1)
    denom = ms_between + (n0 - 1.0) * ms_within
    icc = float(max(0.0, (ms_between - ms_within) / denom)) if denom > 0 else 0.0

    m_bar = n / k
    cv2 = float(np.var(stats["count"], ddof=0) / (m_bar ** 2)) if m_bar > 0 else 0.0
    deff = 1.0 + ((1.0 + cv2) * m_bar - 1.0) * icc
    n_eff = n / deff if deff > 0 else float(n)

    df_tmp["r"] = values - mean_val
    g = df_tmp.groupby("c")["r"].sum().to_numpy(dtype=float)
    cr1_var = (k / (k - 1.0)) * float(np.sum(g ** 2)) / (n ** 2)
    cr1_se = float(np.sqrt(cr1_var))
    t_crit = float(student_t.ppf(0.975, df=max(1, k - 1)))
    ci_lo = max(0.0, 100.0 * (mean_val - t_crit * cr1_se))
    ci_hi = min(100.0, 100.0 * (mean_val + t_crit * cr1_se))
    return {
        "k_clusters": int(k),
        "icc": round(icc, 4),
        "deff": round(deff, 3),
        "n_eff": round(n_eff, 2),
        "naive_se_pct": round(100.0 * naive_se, 3),
        "cr1_se_pct": round(100.0 * cr1_se, 3),
        "ci95_t_low_pct": round(ci_lo, 3),
        "ci95_t_high_pct": round(ci_hi, 3),
    }


def ols_r2(y: np.ndarray, X_dummies: pd.DataFrame) -> float:
    """Compute linear probability R^2 (explained variance / TSS)."""
    X = np.column_stack([np.ones(len(y)), X_dummies.to_numpy(dtype=float)])
    beta, *_ = np.linalg.lstsq(X, y, rcond=None)
    yhat = X @ beta
    tss = float(np.sum((y - y.mean()) ** 2))
    ess = float(np.sum((yhat - y.mean()) ** 2))
    return ess / tss if tss > 0 else 0.0


def logistic_mcfadden_r2(y: np.ndarray, X_dummies: pd.DataFrame) -> float:
    """Compute weakly penalized MLE logistic McFadden pseudo-R^2 (handles separation gracefully)."""
    X = np.column_stack([np.ones(len(y)), X_dummies.to_numpy(dtype=float)])
    p0 = np.clip(y.mean(), 1e-9, 1.0 - 1e-9)
    ll_null = float(np.sum(y * np.log(p0) + (1.0 - y) * np.log(1.0 - p0)))

    def neg_ll(beta: np.ndarray) -> float:
        z = np.clip(X @ beta, -30.0, 30.0)
        ll = np.sum(y * z - np.logaddexp(0.0, z))
        # Tiny Firth-like L2 stabilization (1e-4) only on non-intercepts to prevent infinite logits under complete separation (e.g. cloudflare 54/54)
        pen = 1e-4 * float(np.sum(beta[1:] ** 2))
        return -float(ll) + pen

    res = minimize(neg_ll, np.zeros(X.shape[1]), method="BFGS")
    z = np.clip(X @ res.x, -30.0, 30.0)
    ll_model = float(np.sum(y * z - np.logaddexp(0.0, z)))
    return float(1.0 - ll_model / ll_null) if ll_null < 0 else 0.0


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
    stable_sids = ordered_sids[1:]
    stable = df[df["source_snapshot_id"].isin(stable_sids)].copy()
    stable["snap_order"] = stable["source_snapshot_id"].map({s: i for i, s in enumerate(stable_sids)})
    stable.sort_values(["website_id", "snap_order"], inplace=True)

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
    pd.DataFrame(step_rows).to_csv(RESULTS / "temporal_transitions_by_snapshot.csv", index=False)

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

        cdn_vals = reach_grp["_cdn_status"].tolist()
        cdn_mode = pd.Series(cdn_vals).mode().iloc[0] if cdn_vals else "unreachable"
        cdn_changed = len(set(cdn_vals)) > 1 if cdn_vals else False
        serv_vals = reach_grp["http_server"].fillna("").tolist()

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
                "has_volt_adc": "volt-adc" in serv_vals,
                "any_compat_fallback": bool(reach_grp["_compat"].any()),
                "s2_reachable": bool(r_seq[0]),
                "s8_reachable": bool(r_seq[-1]),
                "s2_pq": bool(grp["_default_pq"].iloc[0]),
                "s8_pq": bool(grp["_default_pq"].iloc[-1]),
            }
        )
    sites_df = pd.DataFrame(site_records)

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
    pd.DataFrame(traj_rows).to_csv(RESULTS / "temporal_cohort_trajectories.csv", index=False)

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

    # Three explicit clustering specifications (avoiding unknown-bucket artifact as primary!)
    y_pq = latest_reach["_default_pq"].astype(float).to_numpy()
    is_known_cdn = latest_reach["_cdn_status"].isin(["cloudflare", "akamai", "cloudfront", "fastly", "other"])
    cdn_7_strata = latest_reach["_cdn_status"].to_numpy()
    cdn_plus_singletons = np.where(is_known_cdn, latest_reach["_cdn_status"], "origin:" + latest_reach["website_id"])
    cdn_plus_shared_srv = np.where(
        is_known_cdn,
        latest_reach["_cdn_status"],
        np.where(
            latest_reach["http_server"].isin(SHARED_ORIGIN_BANNERS),
            "shared_srv:" + latest_reach["http_server"].astype(str),
            "origin:" + latest_reach["website_id"],
        ),
    )
    issuer_clusters = latest_reach["cert_issuer"].fillna("UNKNOWN").to_numpy()

    spec_primary = compute_cluster_metrics(y_pq, cdn_plus_shared_srv)
    spec_singleton = compute_cluster_metrics(y_pq, cdn_plus_singletons)
    spec_7strata_upper = compute_cluster_metrics(y_pq, cdn_7_strata)
    spec_issuer = compute_cluster_metrics(y_pq, issuer_clusters)

    # Variance & deviance explained: sector vs CDN status vs combined
    X_sec = pd.get_dummies(latest_reach["sector"], drop_first=True)
    X_cdn = pd.get_dummies(latest_reach["_cdn_status"], drop_first=True)
    X_both = pd.concat([X_sec, X_cdn], axis=1)
    r2_sector = ols_r2(y_pq, X_sec)
    r2_cdn = ols_r2(y_pq, X_cdn)
    r2_both = ols_r2(y_pq, X_both)
    mcf_sector = logistic_mcfadden_r2(y_pq, X_sec)
    mcf_cdn = logistic_mcfadden_r2(y_pq, X_cdn)
    mcf_both = logistic_mcfadden_r2(y_pq, X_both)

    # Paired endpoint analysis S2 -> S8 (matched doubly reachable = 442)
    matched_both = sites_df[sites_df["s2_reachable"] & sites_df["s8_reachable"]].copy()
    up_442 = int((~matched_both["s2_pq"] & matched_both["s8_pq"]).sum())
    down_442 = int((matched_both["s2_pq"] & ~matched_both["s8_pq"]).sum())
    disc_442 = up_442 + down_442
    naive_mcnemar_p = float(binomtest(max(up_442, down_442), disc_442, 0.5, alternative="two-sided").pvalue)

    latest_primary_map = dict(zip(latest_reach["website_id"], cdn_plus_shared_srv))
    matched_both["cluster_primary"] = matched_both["website_id"].map(latest_primary_map).fillna(
        "origin:" + matched_both["website_id"]
    )
    volt_up = int((~matched_both["s2_pq"] & matched_both["s8_pq"] & matched_both["has_volt_adc"]).sum())
    non_volt_up = up_442 - volt_up
    non_volt_disc = non_volt_up + down_442
    non_volt_mcnemar_p = float(binomtest(max(non_volt_up, down_442), non_volt_disc, 0.5, alternative="two-sided").pvalue) if non_volt_disc else 1.0

    # Cluster bootstrap using the k=225 primary provider+shared-server+singleton cluster structure
    rng = np.random.default_rng(RNG_SEED)
    cluster_groups = [grp for _, grp in matched_both.groupby("cluster_primary")]
    n_clusters = len(cluster_groups)
    boot_deltas = []
    for _ in range(BOOT_REPS):
        sampled = [cluster_groups[idx] for idx in rng.integers(0, n_clusters, size=n_clusters)]
        sub = pd.concat(sampled, ignore_index=True)
        boot_deltas.append(float((sub["s8_pq"].astype(float) - sub["s2_pq"].astype(float)).mean() * 100.0))
    delta_pp = float((matched_both["s8_pq"].astype(float) - matched_both["s2_pq"].astype(float)).mean() * 100.0)
    delta_ci_cluster_primary = [round(float(np.percentile(boot_deltas, 2.5)), 3), round(float(np.percentile(boot_deltas, 97.5)), 3)]

    diffs = (matched_both["s8_pq"].astype(float) - matched_both["s2_pq"].astype(float)).to_numpy() * 100.0
    site_boot_deltas = diffs[rng.integers(0, len(diffs), size=(BOOT_REPS, len(diffs)))].mean(axis=1)
    delta_ci_site = [round(float(np.percentile(site_boot_deltas, 2.5)), 3), round(float(np.percentile(site_boot_deltas, 97.5)), 3)]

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
            "pq_pct": round(100.0 * float(y_pq.mean()), 3),
            "primary_5cdn_shared_srv_singletons": spec_primary,
            "alternative_5cdn_plus_singletons": spec_singleton,
            "cautionary_7cdn_status_strata": spec_7strata_upper,
            "cert_issuer_clusters": spec_issuer,
            "r2_sector_only": round(r2_sector, 4),
            "r2_cdn_status_only": round(r2_cdn, 4),
            "r2_sector_plus_cdn": round(r2_both, 4),
            "mcfadden_pseudo_r2_sector_only": round(mcf_sector, 4),
            "mcfadden_pseudo_r2_cdn_status_only": round(mcf_cdn, 4),
            "mcfadden_pseudo_r2_sector_plus_cdn": round(mcf_both, 4),
        },
        "s2_to_s8_paired_analysis": {
            "matched_both_reachable": int(len(matched_both)),
            "not_both_reachable": int(len(not_both)),
            "pq_up": up_442,
            "pq_down": down_442,
            "net_gain_pp": round(delta_pp, 3),
            "site_bootstrap_ci95_pp": delta_ci_site,
            "primary_cluster_bootstrap_ci95_pp": delta_ci_cluster_primary,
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
    pr = cl["primary_5cdn_shared_srv_singletons"]
    print(
        f"Temporal analysis complete: {summary['stable_cohort_sites']} cohort sites; "
        f"Primary k={pr['k_clusters']} ICC={pr['icc']}, DEFF={pr['deff']}, N_eff={pr['n_eff']}, CR1_SE={pr['cr1_se_pct']}pp; "
        f"McFadden R2(sector)={cl['mcfadden_pseudo_r2_sector_only']} vs R2(cdn)={cl['mcfadden_pseudo_r2_cdn_status_only']}."
    )


if __name__ == "__main__":
    main()
