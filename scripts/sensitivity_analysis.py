"""Experiment B: Global sensitivity analysis, QMC Sobol convergence, and rank stability."""
from __future__ import annotations

import json
import math

import numpy as np
import pandas as pd
from scipy.stats import kendalltau, sobol_indices, spearmanr, uniform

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

RNG_SEED = 20261206
MC_REPS = 2000
SOBOL_N_POW2 = 4096
SOBOL_CONVERGENCE_GRID = [512, 1024, 2048, 4096]
SOBOL_BOOT_RESAMPLES = 500


def jaccard_top_k(scores_a: np.ndarray, scores_b: np.ndarray, k: int) -> float:
    """Compute tie-deterministic Jaccard overlap among highest-risk top-k indices."""
    if len(scores_a) == 0:
        return float("nan")
    k_eff = min(k, len(scores_a))
    top_a = set(np.argsort(-scores_a, kind="mergesort")[:k_eff].tolist())
    top_b = set(np.argsort(-scores_b, kind="mergesort")[:k_eff].tolist())
    return float(len(top_a & top_b) / len(top_a | top_b))


def safe_corr(a: np.ndarray, b: np.ndarray) -> tuple[float, float]:
    """Return Spearman rho and Kendall tau-b, handling constant vectors cleanly."""
    if len(a) < 2 or np.std(a) == 0 or np.std(b) == 0:
        return (float("nan"), float("nan"))
    rho = float(spearmanr(a, b).statistic)
    tau = float(kendalltau(a, b, variant="b").statistic)
    return (rho, tau)


def compute_kex_only_grade(row: pd.Series) -> str:
    """Compute KEX-only grade ignoring the certificate-validity fail gate."""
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
    """Exact HNDL scoring over a reachable DataFrame under specified global assumptions."""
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

    out = np.empty(len(df), dtype=float)
    for idx, (g, sec, sh) in enumerate(zip(grades, sectors, shelves)):
        e = float(exp_map.get(g, 0.0))
        if cert_auth_penalty > 0.0:
            e = min(1.0, e + cert_auth_penalty * (1.0 - e))
        shelf_term = max(0.0, min(1.0, float(sh) / float(shelf_cap_years)))
        w = float(weights.get(sec, weights.get("other", 0.5)))
        out[idx] = math.floor(100.0 * e * (alpha * shelf_term + (1.0 - alpha) * w) + 0.5)
    return out


def compute_sobol_qmc(reachable: pd.DataFrame, seed: int = RNG_SEED) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Compute QMC Sobol indices via scipy.stats.sobol_indices across convergence grid."""
    sectors_arr = reachable["sector"].to_numpy()
    grades_arr = reachable["grade"].to_numpy()
    base_shelf = pd.to_numeric(reachable["shelf_life_years"], errors="coerce").to_numpy(dtype=float)
    base_w = np.array([SECTOR_WEIGHTS[s] for s in sectors_arr], dtype=float)
    exposed_mask = np.isin(grades_arr, ["B", "C", "D", "F"])
    gov_mask = sectors_arr == "government"
    bank_mask = sectors_arr == "banking"

    names = [
        "shelf_life_scale",
        "sector_weight_contrast",
        "alpha_shelf_vs_sector",
        "exposure_grade_A_legacy",
        "exposure_grade_B_nondefault",
        "classical_cert_auth_penalty",
    ]
    dists = [
        uniform(loc=0.5, scale=1.5),  # [0.5, 2.0]
        uniform(loc=0.0, scale=1.5),  # [0.0, 1.5]
        uniform(loc=0.0, scale=1.0),  # [0.0, 1.0]
        uniform(loc=0.0, scale=0.3),  # [0.0, 0.3]
        uniform(loc=0.3, scale=0.7),  # [0.3, 1.0]
        uniform(loc=0.0, scale=0.5),  # [0.0, 0.5]
    ]
    outputs = ["all_reachable_mean_hndl", "exposed_sites_mean_hndl", "gov_minus_banking_hndl_gap"]

    e_base = np.where(np.isin(grades_arr, ["C", "D", "F"]), 1.0, 0.0)[:, None]
    is_a = (grades_arr == "A")[:, None]
    is_b = (grades_arr == "B")[:, None]

    def sobol_func(x: np.ndarray) -> np.ndarray:
        sc, wc, al, ea, eb, cp = x[0], x[1], x[2], x[3], x[4], x[5]
        e_mat = e_base + is_a * ea[None, :] + is_b * eb[None, :]
        e_mat = np.minimum(1.0, e_mat + cp[None, :] * (1.0 - e_mat))
        sh_mat = np.clip((base_shelf[:, None] * sc[None, :]) / 50.0, 0.0, 1.0)
        w_mat = np.clip(0.5 + wc[None, :] * (base_w[:, None] - 0.5), 0.1, 1.0)
        scores = 100.0 * e_mat * (al[None, :] * sh_mat + (1.0 - al[None, :]) * w_mat)
        return np.vstack(
            [
                scores.mean(axis=0),
                scores[exposed_mask].mean(axis=0),
                scores[gov_mask].mean(axis=0) - scores[bank_mask].mean(axis=0),
            ]
        )

    conv_rows = []
    final_res = None
    for n_qmc in SOBOL_CONVERGENCE_GRID:
        res = sobol_indices(func=sobol_func, n=n_qmc, dists=dists, rng=np.random.default_rng(seed))
        for out_idx, out_name in enumerate(outputs):
            for p_idx, p_name in enumerate(names):
                conv_rows.append(
                    {
                        "n_qmc": n_qmc,
                        "output_quantity": out_name,
                        "parameter": p_name,
                        "first_order_Si": round(float(res.first_order[out_idx, p_idx]), 4),
                        "total_order_STi": round(float(res.total_order[out_idx, p_idx]), 4),
                    }
                )
        if n_qmc == SOBOL_N_POW2:
            final_res = res

    assert final_res is not None
    boot = final_res.bootstrap(confidence_level=0.95, n_resamples=SOBOL_BOOT_RESAMPLES)
    sobol_rows = []
    for out_idx, out_name in enumerate(outputs):
        for p_idx, p_name in enumerate(names):
            sobol_rows.append(
                {
                    "output_quantity": out_name,
                    "parameter": p_name,
                    "first_order_Si": round(float(final_res.first_order[out_idx, p_idx]), 4),
                    "first_order_ci95_low": round(float(boot.first_order.confidence_interval.low[out_idx, p_idx]), 4),
                    "first_order_ci95_high": round(float(boot.first_order.confidence_interval.high[out_idx, p_idx]), 4),
                    "total_order_STi": round(float(final_res.total_order[out_idx, p_idx]), 4),
                    "total_order_ci95_low": round(float(boot.total_order.confidence_interval.low[out_idx, p_idx]), 4),
                    "total_order_ci95_high": round(float(boot.total_order.confidence_interval.high[out_idx, p_idx]), 4),
                }
            )
    return pd.DataFrame(sobol_rows), pd.DataFrame(conv_rows)


def build_deterministic_scenarios(latest_reach: pd.DataFrame) -> list[dict[str, object]]:
    """Construct internally consistent deterministic scenarios with explicit assumption tags."""
    base_scores = pd.to_numeric(latest_reach["hndl_risk"], errors="coerce").to_numpy(dtype=float)
    return [
        {
            "scenario_id": "baseline_upstream",
            "category": "baseline",
            "justification": "Exact Q-Day India grade.go formula (alpha=0.6, cap=25y).",
            "scores": base_scores.copy(),
        },
        {
            "scenario_id": "shelf_uniform_10y",
            "category": "hypothetical_sensitivity",
            "justification": "Hypothetical: sets uniform 10y retention across all sectors.",
            "scores": score_dataframe(latest_reach, shelf_override={s: 10.0 for s in SECTOR_DEFAULTS}),
        },
        {
            "scenario_id": "shelf_mosca_long_tail_50y",
            "category": "literature_motivated",
            "justification": "Long-horizon Mosca/NIST IR 8547 sensitivity: gov/health=50y, ins=25y, bank/brok=15y, pay=10y, tel/edu=7y, ecom=5y, media=1y (cap=50y).",
            "scores": score_dataframe(
                latest_reach,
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
        },
        {
            "scenario_id": "shelf_short_horizon",
            "category": "hypothetical_sensitivity",
            "justification": "Hypothetical: halves assumed shelf-life durations to test compression sensitivity.",
            "scores": score_dataframe(
                latest_reach,
                shelf_override={s: max(1.0, 0.5 * v) for s, v in SECTOR_DEFAULTS.items()},
            ),
        },
        {
            "scenario_id": "weights_equal_0.5",
            "category": "hypothetical_sensitivity",
            "justification": "Hypothetical: neutralizes sector importance weights (all w_s=0.5).",
            "scores": score_dataframe(latest_reach, sector_weights={s: 0.5 for s in SECTOR_WEIGHTS}),
        },
        {
            "scenario_id": "weights_cii_binary",
            "category": "hypothetical_sensitivity",
            "justification": "Hypothetical CII binary tiering (gov/health/bank/ins/brok/pay/tel=1.0, edu/ecom/media=0.25).",
            "scores": score_dataframe(
                latest_reach,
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
        },
        {
            "scenario_id": "weights_pii_commerce_telecom_elevated",
            "category": "hypothetical_sensitivity",
            "justification": "Hypothetical: elevates telecom (0.9), ecommerce (0.8), and payments (1.0) weights.",
            "scores": score_dataframe(
                latest_reach,
                sector_weights={**SECTOR_WEIGHTS, "telecom": 0.9, "ecommerce": 0.8, "payments": 1.0},
            ),
        },
        {
            "scenario_id": "weights_alpha_1_shelf_only",
            "category": "hypothetical_sensitivity",
            "justification": "Hypothetical: pure confidentiality shelf-life weighting (alpha=1.0).",
            "scores": score_dataframe(latest_reach, alpha=1.0),
        },
        {
            "scenario_id": "weights_alpha_0_sector_only",
            "category": "hypothetical_sensitivity",
            "justification": "Hypothetical: pure sector-criticality weighting (alpha=0.0).",
            "scores": score_dataframe(latest_reach, alpha=0.0),
        },
        {
            "scenario_id": "exposure_no_partial_credit_B",
            "category": "literature_motivated",
            "justification": "Delgado (2026): passive recording targets default classical handshakes, so e(B)=1.0.",
            "scores": score_dataframe(
                latest_reach,
                exposure_map={"A+": 0.0, "A": 0.0, "B": 1.0, "C": 1.0, "D": 1.0, "F": 1.0},
            ),
        },
        {
            "scenario_id": "exposure_legacy_A_penalty_0.15",
            "category": "hypothetical_sensitivity",
            "justification": "Hypothetical: assigns e(A)=0.15 when TLS 1.0/1.1 downgrade probe succeeds alongside PQ default.",
            "scores": score_dataframe(
                latest_reach,
                exposure_map={"A+": 0.0, "A": 0.15, "B": 0.3, "C": 1.0, "D": 1.0, "F": 1.0},
            ),
        },
        {
            "scenario_id": "exposure_kex_only_decoupled_cert",
            "category": "literature_motivated",
            "justification": "Decouples certificate-validity fail gate from passive HNDL confidentiality exposure.",
            "scores": score_dataframe(latest_reach, kex_only_grade_override=True),
        },
        {
            "scenario_id": "exposure_classical_cert_auth_penalty_0.25",
            "category": "hypothetical_sensitivity",
            "justification": "Hypothetical sensitivity: adds 0.25 classical certificate risk weight reflecting 0% PQC certs (Loizou & Ghadafi 2026).",
            "scores": score_dataframe(latest_reach, cert_auth_penalty=0.25),
        },
    ]


def run_sensitivity_analysis() -> dict[str, object]:
    """Run Experiment B on latest snapshot reachable cohort and verify exact baseline reproduction."""
    RESULTS.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(MASTER_PATH, keep_default_na=True, low_memory=False)
    df["_reachable"] = df["reachable"].map(truth)

    recomputed_g = df.apply(recompute_grade, axis=1)
    recomputed_r = df.apply(recompute_hndl, axis=1)
    grade_mismatch = int((df["grade"].fillna("<null>") != recomputed_g.fillna("<null>")).sum())
    hndl_mismatch = int((pd.to_numeric(df["hndl_risk"], errors="coerce") != recomputed_r).sum())
    if grade_mismatch != 0 or hndl_mismatch != 0:
        raise RuntimeError(f"Baseline HNDL reproduction mismatch: grade={grade_mismatch}, hndl={hndl_mismatch}")

    latest_id = str(df["source_snapshot_id"].max())
    latest_reach = df[(df["source_snapshot_id"] == latest_id) & df["_reachable"]].copy().reset_index(drop=True)
    latest_reach["_kex_only_grade"] = latest_reach.apply(compute_kex_only_grade, axis=1)
    base_scores = pd.to_numeric(latest_reach["hndl_risk"], errors="coerce").to_numpy(dtype=float)
    exposed_mask = base_scores > 0

    base_sector_df = (
        latest_reach.assign(_score=base_scores)
        .groupby("sector")["_score"]
        .mean()
        .reindex(sorted(SECTOR_DEFAULTS.keys() - {"other"}))
    )
    base_sector_ranks = base_sector_df.rank(ascending=False, method="average")

    scenarios = build_deterministic_scenarios(latest_reach)
    scenario_rows = []
    sector_scenario_ranks: dict[str, list[float]] = {s: [] for s in base_sector_df.index}
    for sc in scenarios:
        sc_scores = sc["scores"]
        assert isinstance(sc_scores, np.ndarray)
        rho_all, tau_all = safe_corr(base_scores, sc_scores)
        rho_exp, tau_exp = safe_corr(base_scores[exposed_mask], sc_scores[exposed_mask])
        j50 = jaccard_top_k(base_scores, sc_scores, 50)
        j100 = jaccard_top_k(base_scores, sc_scores, 100)

        sec_means = (
            latest_reach.assign(_score=sc_scores)
            .groupby("sector")["_score"]
            .mean()
            .reindex(base_sector_df.index)
        )
        sec_ranks = sec_means.rank(ascending=False, method="average")
        sec_rho, sec_tau = safe_corr(base_sector_df.to_numpy(), sec_means.to_numpy())
        max_rank_shift = float(np.max(np.abs(sec_ranks.to_numpy() - base_sector_ranks.to_numpy())))
        shifted_sectors = int((np.abs(sec_ranks.to_numpy() - base_sector_ranks.to_numpy()) >= 1.0).sum())

        for sec_name, r_val in sec_ranks.items():
            sector_scenario_ranks[str(sec_name)].append(float(r_val))

        scenario_rows.append(
            {
                "scenario_id": sc["scenario_id"],
                "category": sc["category"],
                "justification": sc["justification"],
                "mean_hndl_reachable": round(float(sc_scores.mean()), 3),
                "site_spearman_rho_all": round(rho_all, 4),
                "site_kendall_tau_all": round(tau_all, 4),
                "site_spearman_rho_exposed": round(rho_exp, 4),
                "site_kendall_tau_exposed": round(tau_exp, 4),
                "top50_jaccard": round(j50, 4),
                "top100_jaccard": round(j100, 4),
                "sector_spearman_rho": round(sec_rho, 4),
                "sector_kendall_tau": round(sec_tau, 4),
                "max_sector_rank_shift": round(max_rank_shift, 2),
                "sectors_shifting_ge1_rank": shifted_sectors,
            }
        )

    scen_df = pd.DataFrame(scenario_rows)
    scen_df.to_csv(RESULTS / "sensitivity_scenarios.csv", index=False)

    # Coherent Monte Carlo global parameter ensemble (all sectors evaluated under same theta^(m))
    rng = np.random.default_rng(RNG_SEED)
    mc_site_rho_all, mc_site_tau_all = [], []
    mc_site_rho_exp, mc_site_tau_exp = [], []
    mc_sec_rho, mc_sec_tau = [], []
    mc_sector_ranks: dict[str, list[float]] = {s: [] for s in base_sector_df.index}

    sectors_series = latest_reach["sector"].to_numpy()
    base_shelf_arr = pd.to_numeric(latest_reach["shelf_life_years"], errors="coerce").to_numpy(dtype=float)

    for _ in range(MC_REPS):
        site_shelf = np.clip(base_shelf_arr * rng.uniform(0.5, 1.5, size=len(latest_reach)), 1.0, 50.0)
        w_draw = {s: float(np.clip(w + rng.uniform(-0.25, 0.25), 0.1, 1.0)) for s, w in SECTOR_WEIGHTS.items()}
        alpha_draw = float(rng.uniform(0.2, 0.8))
        eb_draw = float(rng.uniform(0.3, 1.0))
        ea_draw = float(rng.uniform(0.0, 0.15))
        cert_draw = float(rng.uniform(0.0, 0.35))
        cap_draw = float(rng.choice([25.0, 35.0, 50.0]))
        sc_scores = score_dataframe(
            latest_reach,
            shelf_override=site_shelf,
            sector_weights=w_draw,
            exposure_map={"A+": 0.0, "A": ea_draw, "B": eb_draw, "C": 1.0, "D": 1.0, "F": 1.0},
            alpha=alpha_draw,
            shelf_cap_years=cap_draw,
            cert_auth_penalty=cert_draw,
        )
        r_a, t_a = safe_corr(base_scores, sc_scores)
        r_e, t_e = safe_corr(base_scores[exposed_mask], sc_scores[exposed_mask])
        mc_site_rho_all.append(r_a)
        mc_site_tau_all.append(t_a)
        mc_site_rho_exp.append(r_e)
        mc_site_tau_exp.append(t_e)

        sec_means = pd.Series(sc_scores).groupby(sectors_series).mean().reindex(base_sector_df.index)
        s_ranks = sec_means.rank(ascending=False, method="average")
        sr, st = safe_corr(base_sector_df.to_numpy(), sec_means.to_numpy())
        mc_sec_rho.append(sr)
        mc_sec_tau.append(st)
        for sec_name, rv in s_ranks.items():
            mc_sector_ranks[str(sec_name)].append(float(rv))

    sec_rank_rows = []
    for sec in base_sector_df.index:
        mc_r = np.array(mc_sector_ranks[sec], dtype=float)
        det_r = np.array(sector_scenario_ranks[sec], dtype=float)
        sec_rank_rows.append(
            {
                "sector": sec,
                "baseline_mean_hndl": round(float(base_sector_df[sec]), 3),
                "baseline_rank": float(base_sector_ranks[sec]),
                "deterministic_rank_min": float(np.min(det_r)),
                "deterministic_rank_max": float(np.max(det_r)),
                "mc_rank_median": float(np.median(mc_r)),
                "mc_rank_p05": round(float(np.percentile(mc_r, 5)), 2),
                "mc_rank_p95": round(float(np.percentile(mc_r, 95)), 2),
                "mc_rank_min": float(np.min(mc_r)),
                "mc_rank_max": float(np.max(mc_r)),
                "mc_rank_range": float(np.max(mc_r) - np.min(mc_r)),
            }
        )
    sec_rank_df = pd.DataFrame(sec_rank_rows).sort_values("baseline_rank").reset_index(drop=True)
    sec_rank_df.to_csv(RESULTS / "sensitivity_sector_ranks.csv", index=False)

    sobol_df, conv_df = compute_sobol_qmc(latest_reach)
    sobol_df.to_csv(RESULTS / "sensitivity_sobol_indices.csv", index=False)
    conv_df.to_csv(RESULTS / "sensitivity_sobol_convergence.csv", index=False)

    # Check maximum convergence drift from n=2048 to n=4096
    c2048 = conv_df[conv_df["n_qmc"] == 2048].set_index(["output_quantity", "parameter"])
    c4096 = conv_df[conv_df["n_qmc"] == 4096].set_index(["output_quantity", "parameter"])
    max_si_drift = float(np.max(np.abs(c4096["first_order_Si"] - c2048["first_order_Si"])))
    max_sti_drift = float(np.max(np.abs(c4096["total_order_STi"] - c2048["total_order_STi"])))

    s3_reach = df[(df["source_snapshot_id"] == "2026-10-26") & df["_reachable"]].copy().reset_index(drop=True)
    s3_base = pd.to_numeric(s3_reach["hndl_risk"], errors="coerce").to_numpy(dtype=float)
    s3_no_b_credit = score_dataframe(
        s3_reach,
        exposure_map={"A+": 0.0, "A": 0.0, "B": 1.0, "C": 1.0, "D": 1.0, "F": 1.0},
    )
    s3_b_mask = s3_reach["grade"] == "B"
    s3_rho_all, _ = safe_corr(s3_base, s3_no_b_credit)
    s3_exp_mask = s3_base > 0
    s3_rho_exp, s3_tau_exp = safe_corr(s3_base[s3_exp_mask], s3_no_b_credit[s3_exp_mask])

    summary = {
        "latest_snapshot_id": latest_id,
        "reachable_sites": int(len(latest_reach)),
        "exposed_sites_baseline_gt0": int(exposed_mask.sum()),
        "baseline_exact_reproduction_mismatches": {"grade": grade_mismatch, "hndl": hndl_mismatch},
        "deterministic_scenarios_count": len(scenarios),
        "deterministic_min_site_spearman_all": float(scen_df["site_spearman_rho_all"].min()),
        "deterministic_min_site_spearman_exposed": float(scen_df["site_spearman_rho_exposed"].min()),
        "deterministic_min_site_kendall_exposed": float(scen_df["site_kendall_tau_exposed"].min()),
        "deterministic_min_sector_spearman": float(scen_df["sector_spearman_rho"].min()),
        "deterministic_min_sector_kendall": float(scen_df["sector_kendall_tau"].min()),
        "monte_carlo_reps": MC_REPS,
        "mc_site_spearman_all_median_iqr": [
            round(float(np.median(mc_site_rho_all)), 4),
            round(float(np.percentile(mc_site_rho_all, 25)), 4),
            round(float(np.percentile(mc_site_rho_all, 75)), 4),
        ],
        "mc_site_spearman_exposed_median_p05_p95": [
            round(float(np.median(mc_site_rho_exp)), 4),
            round(float(np.percentile(mc_site_rho_exp, 5)), 4),
            round(float(np.percentile(mc_site_rho_exp, 95)), 4),
        ],
        "mc_site_kendall_exposed_median_p05_p95": [
            round(float(np.median(mc_site_tau_exp)), 4),
            round(float(np.percentile(mc_site_tau_exp, 5)), 4),
            round(float(np.percentile(mc_site_tau_exp, 95)), 4),
        ],
        "mc_sector_spearman_median_p05_p95": [
            round(float(np.median(mc_sec_rho)), 4),
            round(float(np.percentile(mc_sec_rho, 5)), 4),
            round(float(np.percentile(mc_sec_rho, 95)), 4),
        ],
        "mc_sector_kendall_median_p05_p95": [
            round(float(np.median(mc_sec_tau)), 4),
            round(float(np.percentile(mc_sec_tau, 5)), 4),
            round(float(np.percentile(mc_sec_tau, 95)), 4),
        ],
        "sobol_qmc_n": SOBOL_N_POW2,
        "sobol_convergence_max_drift_2048_to_4096": {"Si": round(max_si_drift, 4), "STi": round(max_sti_drift, 4)},
        "sobol_top_drivers_all_reachable": sobol_df[sobol_df["output_quantity"] == "all_reachable_mean_hndl"]
        .sort_values("total_order_STi", ascending=False)
        .head(4)
        .to_dict("records"),
        "supplementary_2026_10_26_grade_B_check": {
            "grade_B_count": int(s3_b_mask.sum()),
            "grade_B_mean_hndl_baseline": round(float(s3_base[s3_b_mask].mean()), 3),
            "grade_B_mean_hndl_no_partial_credit": round(float(s3_no_b_credit[s3_b_mask].mean()), 3),
            "site_spearman_all": round(s3_rho_all, 4),
            "site_spearman_exposed": round(s3_rho_exp, 4),
            "site_kendall_exposed": round(s3_tau_exp, 4),
        },
    }
    (RESULTS / "sensitivity_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    summary = run_sensitivity_analysis()
    print(
        f"Sensitivity analysis complete: MC exposed-site Spearman median={summary['mc_site_spearman_exposed_median_p05_p95'][0]}, "
        f"Sobol max drift={summary['sobol_convergence_max_drift_2048_to_4096']}."
    )


if __name__ == "__main__":
    main()
