"""Compare a fixed set of documented HNDL scoring scenarios."""
from __future__ import annotations

import json
import math
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import kendalltau, spearmanr

from scripts.common import (
    MASTER_PATH,
    PQ_GROUPS,
    RESULTS,
    SECTOR_DEFAULTS,
    SECTOR_WEIGHTS,
    recompute_grade,
    recompute_hndl,
    truth,
)


def compute_kex_only_grade(row: pd.Series) -> str:
    """Regrade key exchange without treating certificate validity as a KEX failure."""
    version = str(row.get("tls_max_version", ""))
    default_pq = str(row.get("tls_default_group", "")) in PQ_GROUPS
    pq_only = truth(row.get("tls_pq_x25519mlkem768"))
    pq_alt = truth(row.get("tls_pq_secp256r1mlkem768")) or truth(row.get("tls_pq_secp384r1mlkem1024"))
    legacy = truth(row.get("tls_legacy_enabled"))
    tls13 = truth(row.get("probe_tls13_ok")) or version == "TLS1.3"
    if version in {"TLS1.0", "TLS1.1"}:
        return "F"
    if pq_only and default_pq:
        return "A" if legacy else "A+"
    if pq_only or pq_alt:
        return "B"
    if tls13:
        return "C"
    return "D"


def score_dataframe(
    df: pd.DataFrame,
    shelf_override: dict[str, float] | np.ndarray | None = None,
    sector_weights: dict[str, float] | None = None,
    exposure_map: dict[str | None, float] | None = None,
    alpha: float = 0.6,
    shelf_cap_years: float = 25.0,
    cert_auth_penalty: float = 0.0,
    kex_only_grade_override: bool = False,
) -> np.ndarray:
    """Apply the published score formula under one explicit parameter choice."""
    weights = sector_weights if sector_weights is not None else SECTOR_WEIGHTS
    exp_map = exposure_map if exposure_map is not None else {"A+": 0.0, "A": 0.0, "B": 0.3, "C": 1.0, "D": 1.0, "F": 1.0}
    grades = df["_kex_only_grade"].tolist() if kex_only_grade_override else df["grade"].tolist()
    sectors = df["sector"].tolist()
    if isinstance(shelf_override, np.ndarray):
        shelves = shelf_override.tolist()
    elif isinstance(shelf_override, dict):
        shelves = [shelf_override.get(s, float(SECTOR_DEFAULTS.get(s, 10))) for s in sectors]
    else:
        shelves = pd.to_numeric(df["shelf_life_years"], errors="coerce").tolist()

    scores = np.empty(len(df), dtype=float)
    for i, (grade, sector, shelf) in enumerate(zip(grades, sectors, shelves)):
        exposure = float(exp_map.get(grade, 0.0))
        if cert_auth_penalty > 0:
            exposure = min(1.0, exposure + cert_auth_penalty * (1.0 - exposure))
        lifetime = max(0.0, min(1.0, float(shelf) / float(shelf_cap_years)))
        sector_weight = float(weights.get(sector, weights.get("other", 0.5)))
        scores[i] = math.floor(100.0 * exposure * (alpha * lifetime + (1.0 - alpha) * sector_weight) + 0.5)
    return scores


def scenario_specs() -> list[dict[str, Any]]:
    """Return the shared 13-scenario set used by both sensitivity and bounds analyses."""
    baseline = {
        "scenario_id": "baseline_upstream",
        "category": "baseline",
        "description": "Upstream score formula with its published inputs.",
    }
    return [
        baseline,
        {
            "scenario_id": "shelf_uniform_10y",
            "category": "hypothetical_stress_test",
            "description": "Set every sector's assumed confidentiality lifetime to 10 years.",
            "shelf_override": {s: 10.0 for s in SECTOR_DEFAULTS},
        },
        {
            "scenario_id": "shelf_mosca_long_tail_50y",
            "category": "literature_informed",
            "description": "Illustrative long-retention scenario motivated by HNDL planning; sector lifetimes are analyst choices, not values prescribed by NIST or Mosca.",
            "shelf_override": {
                "government": 50.0, "healthcare": 50.0, "insurance": 25.0,
                "banking": 15.0, "stock_broking": 15.0, "payments": 10.0,
                "telecom": 7.0, "education": 7.0, "ecommerce": 5.0, "media": 1.0,
            },
            "shelf_cap_years": 50.0,
        },
        {
            "scenario_id": "shelf_short_horizon",
            "category": "hypothetical_stress_test",
            "description": "Halve the source lifetime assumptions, with a one-year minimum.",
            "shelf_override": {s: max(1.0, 0.5 * v) for s, v in SECTOR_DEFAULTS.items()},
        },
        {
            "scenario_id": "weights_equal_0.5",
            "category": "hypothetical_stress_test",
            "description": "Set every sector importance weight to 0.5.",
            "sector_weights": {s: 0.5 for s in SECTOR_WEIGHTS},
        },
        {
            "scenario_id": "weights_cii_binary",
            "category": "hypothetical_stress_test",
            "description": "Apply a deliberately coarse critical-infrastructure tier: selected sectors 1.0, others 0.25.",
            "sector_weights": {
                "government": 1.0, "healthcare": 1.0, "banking": 1.0,
                "insurance": 1.0, "stock_broking": 1.0, "payments": 1.0,
                "telecom": 1.0, "education": 0.25, "ecommerce": 0.25,
                "media": 0.25, "other": 0.5,
            },
        },
        {
            "scenario_id": "weights_pii_commerce_telecom_elevated",
            "category": "hypothetical_stress_test",
            "description": "Raise telecom, ecommerce, and payments weights.",
            "sector_weights": {**SECTOR_WEIGHTS, "telecom": 0.9, "ecommerce": 0.8, "payments": 1.0},
        },
        {
            "scenario_id": "weights_alpha_1_shelf_only",
            "category": "hypothetical_stress_test",
            "description": "Use only the assumed confidentiality-lifetime term (alpha=1).",
            "alpha": 1.0,
        },
        {
            "scenario_id": "weights_alpha_0_sector_only",
            "category": "hypothetical_stress_test",
            "description": "Use only the sector-weight term (alpha=0).",
            "alpha": 0.0,
        },
        {
            "scenario_id": "exposure_no_partial_credit_B",
            "category": "literature_informed",
            "description": "For passive HNDL exposure, give no credit when PQ support appears only in non-default probes; no Grade-B sites occur in the latest snapshot.",
            "exposure_map": {"A+": 0.0, "A": 0.0, "B": 1.0, "C": 1.0, "D": 1.0, "F": 1.0},
        },
        {
            "scenario_id": "exposure_legacy_A_penalty_0.15",
            "category": "hypothetical_stress_test",
            "description": "Assign a 0.15 exposure to Grade A where legacy TLS is also enabled.",
            "exposure_map": {"A+": 0.0, "A": 0.15, "B": 0.3, "C": 1.0, "D": 1.0, "F": 1.0},
        },
        {
            "scenario_id": "exposure_kex_only_decoupled_cert",
            "category": "literature_informed",
            "description": "Separate certificate-validity failure from passive key-exchange confidentiality exposure.",
            "kex_only_grade_override": True,
        },
        {
            "scenario_id": "exposure_classical_cert_auth_penalty_0.25",
            "category": "hypothetical_stress_test",
            "description": "Add a hypothetical 0.25 penalty for classical certificate authentication.",
            "cert_auth_penalty": 0.25,
        },
    ]


def score_scenario(df: pd.DataFrame, spec: dict[str, Any]) -> np.ndarray:
    return score_dataframe(
        df,
        shelf_override=spec.get("shelf_override"),
        sector_weights=spec.get("sector_weights"),
        exposure_map=spec.get("exposure_map"),
        alpha=float(spec.get("alpha", 0.6)),
        shelf_cap_years=float(spec.get("shelf_cap_years", 25.0)),
        cert_auth_penalty=float(spec.get("cert_auth_penalty", 0.0)),
        kex_only_grade_override=bool(spec.get("kex_only_grade_override", False)),
    )


def correlation(a: np.ndarray, b: np.ndarray) -> tuple[float, float]:
    """Return rank correlations, with stable values for constant or one-element arrays."""
    if len(a) < 2 or np.std(a) == 0 or np.std(b) == 0:
        return float("nan"), float("nan")
    return (
        float(spearmanr(a, b).statistic),
        float(kendalltau(a, b, variant="b").statistic),
    )


def run_sensitivity_analysis() -> dict[str, Any]:
    RESULTS.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(MASTER_PATH, keep_default_na=True, low_memory=False)
    df["_reachable"] = df["reachable"].map(truth)
    latest_id = str(df["source_snapshot_id"].max())

    recomputed_grade = df.apply(recompute_grade, axis=1)
    recomputed_hndl = df.apply(recompute_hndl, axis=1)
    grade_mismatch = int((df["grade"].fillna("<null>") != recomputed_grade.fillna("<null>")).sum())
    hndl_mismatch = int((pd.to_numeric(df["hndl_risk"], errors="coerce") != recomputed_hndl).sum())
    if grade_mismatch or hndl_mismatch:
        raise RuntimeError(f"Baseline recomputation mismatch: grade={grade_mismatch}, HNDL={hndl_mismatch}")

    latest = df[(df["source_snapshot_id"] == latest_id) & df["_reachable"]].copy().reset_index(drop=True)
    latest["_kex_only_grade"] = latest.apply(compute_kex_only_grade, axis=1)
    baseline_scores = pd.to_numeric(latest["hndl_risk"], errors="coerce").to_numpy(dtype=float)
    scenario_rows: list[dict[str, Any]] = []
    rank_rows: list[dict[str, Any]] = []
    scenario_scores: dict[str, np.ndarray] = {}
    base_sector_means = latest.assign(_score=baseline_scores).groupby("sector")["_score"].mean().sort_index()
    base_sector_ranks = base_sector_means.rank(ascending=False, method="average")

    for spec in scenario_specs():
        scores = baseline_scores.copy() if spec["scenario_id"] == "baseline_upstream" else score_scenario(latest, spec)
        scenario_scores[spec["scenario_id"]] = scores
        site_rho, _ = correlation(baseline_scores, scores)
        sector_means = latest.assign(_score=scores).groupby("sector")["_score"].mean().reindex(base_sector_means.index)
        sector_ranks = sector_means.rank(ascending=False, method="average")
        sector_rho, sector_tau = correlation(base_sector_means.to_numpy(), sector_means.to_numpy())
        rank_shift = np.abs(sector_ranks.to_numpy() - base_sector_ranks.to_numpy())
        scenario_rows.append(
            {
                "scenario_id": spec["scenario_id"],
                "category": spec["category"],
                "description": spec["description"],
                "mean_hndl_reachable": round(float(scores.mean()), 3),
                "mean_change_from_baseline": round(float(scores.mean() - baseline_scores.mean()), 3),
                "site_spearman_vs_baseline": round(site_rho, 4),
                "sector_spearman_vs_baseline": round(sector_rho, 4),
                "sector_kendall_vs_baseline": round(sector_tau, 4),
                "max_sector_rank_shift": round(float(rank_shift.max()), 2),
                "sectors_shifting_at_least_one_rank": int((rank_shift >= 1.0).sum()),
            }
        )
        for sector in base_sector_means.index:
            rank_rows.append(
                {
                    "scenario_id": spec["scenario_id"],
                    "category": spec["category"],
                    "sector": str(sector),
                    "mean_hndl": round(float(sector_means[sector]), 3),
                    "rank": float(sector_ranks[sector]),
                    "baseline_rank": float(base_sector_ranks[sector]),
                    "rank_shift": round(float(sector_ranks[sector] - base_sector_ranks[sector]), 2),
                }
            )

    scenarios = pd.DataFrame(scenario_rows)
    ranks = pd.DataFrame(rank_rows)
    scenarios.to_csv(RESULTS / "sensitivity_scenarios.csv", index=False)
    ranks.to_csv(RESULTS / "sensitivity_sector_ranks.csv", index=False)

    literature = scenarios[scenarios["category"] == "literature_informed"]
    stress = scenarios[scenarios["category"] == "hypothetical_stress_test"]
    transition = df[(df["source_snapshot_id"] == "2026-10-26") & df["_reachable"]].copy()
    transition["kex_only_grade"] = transition.apply(compute_kex_only_grade, axis=1)
    transition["no_partial_credit_score"] = score_dataframe(
        transition,
        exposure_map={"A+": 0.0, "A": 0.0, "B": 1.0, "C": 1.0, "D": 1.0, "F": 1.0},
    )
    grade_b = transition["grade"] == "B"

    summary: dict[str, Any] = {
        "latest_snapshot_id": latest_id,
        "reachable_sites": int(len(latest)),
        "baseline_exposed_sites": int((baseline_scores > 0).sum()),
        "baseline_exact_recomputation_mismatches": {"grade": grade_mismatch, "hndl": hndl_mismatch},
        "deterministic_scenarios_count": int(len(scenarios)),
        "scenario_category_counts": {str(k): int(v) for k, v in scenarios["category"].value_counts().items()},
        "selected_scenario_mean_hndl_range": [
            round(float(scenarios["mean_hndl_reachable"].min()), 3),
            round(float(scenarios["mean_hndl_reachable"].max()), 3),
        ],
        "literature_informed_sector_stability": {
            "scenario_ids": literature["scenario_id"].tolist(),
            "minimum_kendall_tau_vs_baseline": round(float(literature["sector_kendall_vs_baseline"].min()), 4),
            "maximum_rank_shift": float(literature["max_sector_rank_shift"].max()),
        },
        "hypothetical_stress_test_results": {
            "scenario_ids": stress["scenario_id"].tolist(),
            "maximum_rank_shift": float(stress["max_sector_rank_shift"].max()),
        },
        "scenario_scope_note": (
            "These are discrete assumption comparisons, not a probability distribution or estimate of true risk. "
            "Results depend on the chosen scenarios. The long-retention sector values are illustrative analyst choices."
        ),
        "supplementary_2026_10_26_grade_b_check": {
            "grade_b_count": int(grade_b.sum()),
            "grade_b_mean_hndl_baseline": round(float(pd.to_numeric(transition.loc[grade_b, "hndl_risk"]).mean()), 3),
            "grade_b_mean_hndl_no_partial_credit": round(float(transition.loc[grade_b, "no_partial_credit_score"].mean()), 3),
        },
    }
    (RESULTS / "sensitivity_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    summary = run_sensitivity_analysis()
    print(
        "Scenario comparison complete: "
        f"{summary['deterministic_scenarios_count']} scenarios; "
        f"literature-informed minimum Kendall tau="
        f"{summary['literature_informed_sector_stability']['minimum_kendall_tau_vs_baseline']}."
    )


if __name__ == "__main__":
    main()
