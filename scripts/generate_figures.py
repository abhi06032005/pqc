"""Generate publication-quality Phase 2 figures from verified experiment results."""
from __future__ import annotations

import json

import matplotlib
matplotlib.use("Agg")
import matplotlib.dates as mdates
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from scripts.common import RESULTS

plt.rcParams.update(
    {
        "font.size": 10,
        "axes.titlesize": 11,
        "axes.labelsize": 10,
        "xtick.labelsize": 9,
        "ytick.labelsize": 9,
        "legend.fontsize": 8.5,
        "axes.spines.top": False,
        "axes.spines.right": False,
    }
)


def plot_missingness_manski() -> None:
    """Figure 1: Complete-case vs Manski non-ignorable missingness bounds across time and sectors."""
    snap = pd.read_csv(RESULTS / "missingness_snapshot_comparison.csv")
    sec = pd.read_csv(RESULTS / "missingness_sector_comparison.csv").sort_values("cc_pq_pct", ascending=True)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 5.0))

    dates = pd.to_datetime(snap["measurement_timestamp"], utc=True)
    ax1.fill_between(
        dates,
        snap["manski_pq_low"],
        snap["manski_pq_high"],
        color="#264653",
        alpha=0.18,
        label="Manski identification bounds",
    )
    ax1.fill_between(
        dates,
        snap["cc_pq_ci95_low"],
        snap["cc_pq_ci95_high"],
        color="#2a9d8f",
        alpha=0.22,
        label="Complete-case 95% Wilson CI",
    )
    ax1.plot(dates, snap["cc_pq_pct"], marker="o", color="#2a9d8f", lw=2.0, label="Complete-case PQ default (%)")
    ax1.plot(dates, snap["explicit_pq_pct"], marker="s", linestyle="--", color="#e76f51", lw=1.6, label="Observed PQ / Total cohort (%)")

    s2_dt = dates.iloc[1]
    s3_dt = dates.iloc[2]
    ax1.axvspan(s2_dt, s3_dt, color="#e9c46a", alpha=0.22)
    ax1.annotate(
        "Execution shift\n(S2→S3: 35 classical\nsites unreachable)",
        xy=(s3_dt, snap["cc_pq_pct"].iloc[2]),
        xytext=(s3_dt + pd.Timedelta(days=2), 45.0),
        arrowprops={"arrowstyle": "->", "color": "#444444", "lw": 1.0},
        fontsize=8,
        bbox={"boxstyle": "round,pad=0.25", "fc": "#fff8e7", "ec": "#d4a373", "alpha": 0.9},
    )
    ax1.xaxis.set_major_formatter(mdates.DateFormatter("%d %b", tz=mdates.UTC))
    ax1.tick_params(axis="x", rotation=25)
    ax1.set_ylim(35, 72)
    ax1.set_ylabel("Default PQ key-exchange rate (%)")
    ax1.set_xlabel("Measurement timestamp (UTC)")
    ax1.set_title("A. Longitudinal PQ Adoption vs. Manski Bounds")
    ax1.grid(axis="y", alpha=0.25)
    ax1.legend(frameon=False, loc="lower right")

    y = np.arange(len(sec))
    ax2.hlines(y, sec["manski_pq_low"], sec["manski_pq_high"], color="#264653", lw=6, alpha=0.28, label="Manski bounds (unknown ∈ [0,1])")
    ax2.errorbar(
        sec["cc_pq_pct"],
        y,
        xerr=[sec["cc_pq_pct"] - sec["cc_pq_ci95_low"], sec["cc_pq_ci95_high"] - sec["cc_pq_pct"]],
        fmt="o",
        color="#2a9d8f",
        ecolor="#2a9d8f",
        elinewidth=1.4,
        capsize=3,
        label="Complete-case % (95% Wilson CI)",
    )
    ax2.scatter(sec["explicit_pq_pct"], y, marker="s", s=34, color="#e76f51", zorder=4, label="Lower bound (PQ / Total)")
    labels = [f"{r['sector']} (n={int(r['n_total'])}, miss={r['unreachable_pct']:.1f}%)" for _, r in sec.iterrows()]
    ax2.set_yticks(y, labels)
    ax2.set_xlim(15, 102)
    ax2.set_ylim(-2.1, len(sec) - 0.3)
    ax2.set_xlabel("Default PQ key-exchange rate (%)")
    ax2.set_title("B. Latest Snapshot (2026-11-30) Sector Bounds")
    ax2.grid(axis="x", alpha=0.25)
    ax2.legend(frameon=False, loc="lower right")

    fig.tight_layout()
    fig.savefig(RESULTS / "fig1_missingness_manski_bounds.png", dpi=300)
    plt.close(fig)


def plot_measurement_scenarios() -> None:
    """Figure 2: Deterministic score and sector-rank comparisons across stated scenarios."""
    scenarios = pd.read_csv(RESULTS / "sensitivity_scenarios.csv")
    baseline_score = float(scenarios.loc[scenarios["category"] == "baseline", "mean_hndl_reachable"].iloc[0])
    short_names = {
        "baseline_upstream": "Baseline",
        "shelf_uniform_10y": "Uniform 10 y",
        "shelf_mosca_long_tail_50y": "Long-retention*",
        "shelf_short_horizon": "Short retention",
        "weights_equal_0.5": "Equal weights",
        "weights_cii_binary": "Binary tiers",
        "weights_pii_commerce_telecom_elevated": "Raised PII weights",
        "weights_alpha_1_shelf_only": "Lifetime only",
        "weights_alpha_0_sector_only": "Sector only",
        "exposure_no_partial_credit_B": "No Grade-B credit",
        "exposure_legacy_A_penalty_0.15": "Legacy TLS penalty",
        "exposure_kex_only_decoupled_cert": "Separate cert validity",
        "exposure_classical_cert_auth_penalty_0.25": "Cert stress penalty",
    }
    palette = {
        "baseline": "#264653",
        "literature_informed": "#2a9d8f",
        "hypothetical_stress_test": "#e9a03b",
    }
    scenarios = scenarios.iloc[::-1].reset_index(drop=True)
    colors = [palette[c] for c in scenarios["category"]]
    labels = [short_names.get(s, s) for s in scenarios["scenario_id"]]
    y = np.arange(len(scenarios))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.4, 6.0), sharey=True)
    ax1.barh(y, scenarios["mean_hndl_reachable"], color=colors, height=0.72)
    ax1.set_yticks(y, labels)
    ax1.set_xlim(0, 35)
    ax1.set_xlabel("Mean HNDL score (0–100)")
    ax1.set_title("A. Mean score under each stated choice")
    ax1.grid(axis="x", alpha=0.25)
    ax1.axvline(baseline_score, color="#264653", linestyle=":", linewidth=1.2)

    ax2.scatter(
        scenarios["sector_kendall_vs_baseline"],
        y,
        c=colors,
        s=48,
        zorder=3,
    )
    ax2.axvline(1.0, color="#264653", linestyle=":", linewidth=1.2)
    ax2.set_xlim(0.65, 1.03)
    ax2.set_xlabel("Sector-rank agreement with baseline (Kendall τ)")
    ax2.set_title("B. Sector ordering across scenarios")
    ax2.grid(axis="x", alpha=0.25)
    from matplotlib.lines import Line2D
    legend = [
        Line2D([0], [0], marker="s", color="none", markerfacecolor=palette[key], markersize=8, label=label)
        for key, label in [
            ("baseline", "Upstream baseline"),
            ("literature_informed", "Literature-informed"),
            ("hypothetical_stress_test", "Hypothetical stress test"),
        ]
    ]
    ax2.legend(handles=legend, frameon=False, loc="lower right")
    fig.text(0.01, 0.01, "*Sector lifetime values in this illustrative scenario are analyst-selected.", fontsize=8)
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    fig.savefig(RESULTS / "fig2_measurement_scenarios.png", dpi=300)
    plt.close(fig)


def plot_temporal_and_clustering() -> None:
    """Figure 3: CDN/edge concentration and 489-site stable cohort longitudinal trajectories."""
    cdn = pd.read_csv(RESULTS / "temporal_cdn_clustering.csv").sort_values("reachable_sites", ascending=True)
    tsum = json.loads((RESULTS / "temporal_summary.json").read_text(encoding="utf-8"))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.4, 5.2))

    y = np.arange(len(cdn))
    pq = cdn["default_pq_sites"].to_numpy()
    non_pq = (cdn["reachable_sites"] - cdn["default_pq_sites"]).to_numpy()
    ax1.barh(y, pq, color="#2a9d8f", label="Default PQ hybrid")
    ax1.barh(y, non_pq, left=pq, color="#e76f51", alpha=0.85, label="Classical default")
    for idx, (_, row) in enumerate(cdn.iterrows()):
        ax1.text(
            row["reachable_sites"] + 3,
            idx,
            f"{row['default_pq_pct']:.1f}% PQ ({int(row['default_pq_sites'])}/{int(row['reachable_sites'])})",
            va="center",
            fontsize=8.2,
        )
    pretty_cdn = {
        "unknown_no_header_match": "Unclassified (no header match)",
        "cloudfront": "Amazon CloudFront",
        "cloudflare": "Cloudflare",
        "akamai": "Akamai",
        "other": "Other provider label",
        "unknown_head_failed": "Unclassified (HEAD failed)",
        "fastly": "Fastly",
    }
    ax1.set_yticks(y, [pretty_cdn.get(c, c) for c in cdn["http_cdn_status"]])
    ax1.set_xlim(0, 290)
    ax1.set_xlabel("Reachable websites (2026-11-30; total n=446)")
    ax1.set_title("A. Default PQ by observed provider label")
    ax1.grid(axis="x", alpha=0.25)
    cl = tsum["latest_cdn_clustering"]
    pr = cl["primary_5cdn_shared_srv_singletons"]
    ax1.text(
        0.97,
        0.16,
        f"Heuristic grouping: {pr['k_clusters']} clusters\nEstimated variance inflation: {pr['deff']:.1f}×\nCluster-robust SE: {pr['cr1_se_pct']:.2f} pp\n(estimate depends on grouping)",
        transform=ax1.transAxes,
        ha="right",
        va="bottom",
        fontsize=8.0,
        bbox={"boxstyle": "round,pad=0.3", "fc": "#f8f9fa", "ec": "#adb5bd"},
    )
    ax1.legend(frameon=False, loc="lower right")

    pq_traj = tsum["default_pq_trajectories"]
    cats = [
        ("Persistent PQ\n(all reachable)", pq_traj["persistent_pq_default"], "#2a9d8f"),
        ("Never PQ\n(all reachable)", pq_traj["never_pq_default"], "#457b9d"),
        ("Reachable ≤1 scan\n(missingness-dominated)", pq_traj["insufficient_reachability_le1"], "#8d99ae"),
        ("Monotonic 0→1\n(11/28 share proxy banner)", pq_traj["monotonic_upward_adoption"], "#e9c46a"),
        ("Intermittent 1→0→1\n(all 6 on 'other' CDN)", pq_traj["intermittent_oscillating_pq"], "#f4a261"),
        ("Monotonic 1→0\n(regression)", pq_traj["monotonic_downward_regression"], "#d62828"),
    ]
    labels_b = [c[0] for c in cats]
    vals_b = [c[1] for c in cats]
    cols_b = [c[2] for c in cats]
    yb = np.arange(len(cats))[::-1]
    ax2.barh(yb, vals_b, color=cols_b)
    for y_pos, val in zip(yb, vals_b):
        pct = 100.0 * val / 489.0
        ax2.text(val + 4, y_pos, f"{val} ({pct:.1f}%)", va="center", fontsize=8.5)
    ax2.set_yticks(yb, labels_b)
    ax2.set_xlim(0, 295)
    ax2.set_xlabel("Websites in 7-snapshot stable cohort (n=489)")
    ax2.set_title("B. Longitudinal Default PQ Trajectories (S2–S8)")
    ax2.grid(axis="x", alpha=0.25)

    fig.tight_layout()
    fig.savefig(RESULTS / "fig3_temporal_trajectories_and_clustering.png", dpi=300)
    plt.close(fig)


def plot_framework_comparison() -> None:
    """Figure 4: Original point HNDL vs coherent global scenario envelopes and decoupled surfaces."""
    comp = pd.read_csv(RESULTS / "framework_comparison_sectors.csv").sort_values("orig_cc_hndl_mean", ascending=True)
    fsum = json.loads((RESULTS / "framework_summary.json").read_text(encoding="utf-8"))
    sp = fsum["sector_pair_separability_coherent"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.4, 5.2))

    y = np.arange(len(comp))
    ax1.hlines(
        y,
        comp["dim5_coherent_joint_low"],
        comp["dim5_coherent_joint_high"],
        color="#264653",
        lw=6.5,
        alpha=0.25,
        label="Coherent global scenario + missingness envelope",
    )
    ax1.hlines(
        y,
        comp["cc_coherent_scen_low"],
        comp["cc_coherent_scen_high"],
        color="#457b9d",
        lw=3.0,
        alpha=0.80,
        label="Coherent scenario CC range (reachable only)",
    )
    ax1.scatter(comp["orig_cc_hndl_mean"], y, color="#d62828", s=55, zorder=5, label="Original complete-case mean")
    ax1.scatter(comp["orig_naive_hndl_mean"], y, color="#f4a261", marker="D", s=42, zorder=4, label="Original naive (unreachable=0)")
    ax1.set_yticks(y, comp["sector"])
    ax1.set_xlim(-2, 84)
    ax1.set_xlabel("HNDL risk score (0–100)")
    ax1.set_title("A. Point HNDL Means vs. Coherent Scenario Envelopes")
    ax1.grid(axis="x", alpha=0.25)
    ax1.text(
        0.97,
        0.24,
        f"Joint coherent overlap: {sp['joint_coherent_envelope_overlapping_pairs']}/{sp['total_sector_pairs']} ({sp['joint_coherent_envelope_overlapping_pct']:.1f}%)\nWithin-scenario rank reversals: {sp['within_scenario_deterministic_rank_reversal_pairs']}/{sp['total_sector_pairs']} ({sp['within_scenario_deterministic_rank_reversal_pct']:.1f}%)",
        transform=ax1.transAxes,
        ha="right",
        va="bottom",
        fontsize=8.0,
        bbox={"boxstyle": "round,pad=0.3", "fc": "#fff8e7", "ec": "#d4a373"},
    )
    ax1.legend(frameon=False, loc="lower right")

    h = 0.28
    ax2.barh(y + h, comp["completeness_pct"], height=h, color="#457b9d", label="Dim 3: Reachability completeness (%)")
    ax2.barh(y, comp["dim1_pq_clean_pct_total"], height=h, color="#2a9d8f", label="Dim 1: Clean PQ KEX / Total (%)")
    ax2.barh(y - h, comp["dim2_pqc_cert_pct_reach"], height=h, color="#d62828", label="Dim 2: PQC cert auth (0.0% across all)")
    ax2.set_yticks(y, comp["sector"])
    ax2.set_xlim(0, 108)
    ax2.set_ylim(-2.1, len(comp) - 0.3)
    ax2.set_xlabel("Percentage of sector cohort (%)")
    ax2.set_title("B. Decoupled Readiness Surfaces by Sector")
    ax2.grid(axis="x", alpha=0.25)
    ax2.legend(frameon=False, loc="lower right")

    fig.tight_layout()
    fig.savefig(RESULTS / "fig4_framework_uncertainty_comparison.png", dpi=300)
    plt.close(fig)


def main() -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    plot_missingness_manski()
    plot_measurement_scenarios()
    plot_temporal_and_clustering()
    plot_framework_comparison()
    print("Generated 4 publication-quality Phase 2 figures in results/.")


if __name__ == "__main__":
    main()
