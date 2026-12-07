"""Comprehensive recomputation, provenance, sanitization, and Phase 2 invariant tests."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess

import pandas as pd

from scripts.common import (
    MASTER_PATH,
    PIN_PATH,
    REDACT_HTTP_SERVERS,
    REPO,
    RESULTS,
    ROOT,
    classify_cdn_status,
    classify_cert_auth,
    classify_cert_validity,
    classify_default_kex,
    classify_pq_support,
    compute_hndl_from_params,
    recompute_grade,
    recompute_hndl,
    scan_json_files,
    truth,
)
from scripts.missingness_analysis import summarize_group
from scripts.validate_data import validate_snapshots, verify_provenance
from scripts.verify_raw_recomputation import verify_directly_from_raw_json

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"\[[0-9a-fA-F:]{3,}\]")


def test_snapshots_pass_upstream_schema_uniqueness_and_provenance():
    """Verify upstream schema compliance, host uniqueness, pin checksums, and Git commit blobs."""
    assert scan_json_files()
    assert validate_snapshots() == []
    prov, errs = verify_provenance()
    assert errs == []
    assert prov["pin_verified"] is True
    if (REPO / ".git").exists():
        assert prov["upstream_git_verified"] is True
        pin = json.loads(PIN_PATH.read_text(encoding="utf-8"))
        for entry in pin["snapshots"]:
            git_bytes = subprocess.check_output(
                ["git", "-C", str(REPO), "show", f"{entry['commit_sha']}:{entry['source_path']}"]
            )
            disk_bytes = (ROOT / entry["raw_file"]).read_bytes()
            assert hashlib.sha256(git_bytes).hexdigest() == hashlib.sha256(disk_bytes).hexdigest()


def test_recomputed_grades_and_hndl_match_upstream_row_by_row():
    """Independently recompute Grade() and HNDLRisk() across all 3,918 rows from CSV and raw JSONs."""
    df = pd.read_csv(MASTER_PATH, keep_default_na=True, low_memory=False)
    assert len(df) == 3918
    recomputed_g = df.apply(recompute_grade, axis=1)
    recomputed_r = df.apply(recompute_hndl, axis=1)
    assert (df["grade"].fillna("<null>") == recomputed_g.fillna("<null>")).all()
    assert (pd.to_numeric(df["hndl_risk"], errors="coerce") == recomputed_r).all()

    raw_audit = verify_directly_from_raw_json()
    assert raw_audit["raw_total_observations"] == 3918
    assert raw_audit["raw_unique_hosts"] == 570
    assert raw_audit["raw_total_unreachable"] == 311
    for _, sdata in raw_audit["by_snapshot"].items():
        assert sdata["grade_mismatches"] == 0
        assert sdata["hndl_mismatches"] == 0


def test_saved_exploratory_statistics_match_direct_recomputation():
    """Recompute key metrics from raw JSON and master_dataset.csv and assert exact equality."""
    df = pd.read_csv(MASTER_PATH, keep_default_na=True, low_memory=False)
    df["_reach"] = df["reachable"].map(truth)
    df["_pq"] = df["tls_default_group"].isin({"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"})
    saved = json.loads((RESULTS / "exploratory_statistics.json").read_text(encoding="utf-8"))
    raw_audit = json.loads((RESULTS / "raw_json_independent_audit.json").read_text(encoding="utf-8"))

    assert saved["observations"] == len(df) == raw_audit["raw_total_observations"]
    assert saved["unique_websites"] == int(df["website_id"].nunique()) == raw_audit["raw_unique_hosts"]
    assert saved["snapshots"] == int(df["source_snapshot_id"].nunique()) == raw_audit["raw_snapshots"]
    assert saved["unreachable_observations"] == int((~df["_reach"]).sum()) == raw_audit["raw_total_unreachable"]
    assert saved["paired_pq_up"] == raw_audit["raw_s2_to_s8_pq_up"]
    assert saved["paired_pq_down"] == raw_audit["raw_s2_to_s8_pq_down"]

    latest = df[df["source_snapshot_id"] == saved["latest_snapshot_id"]]
    recomputed_latest_pq_pct = 100.0 * float(latest["_pq"].sum()) / float(latest["_reach"].sum())
    assert abs(saved["latest_default_pq_pct_reachable"] - recomputed_latest_pq_pct) < 1e-9

    snap_csv = pd.read_csv(RESULTS / "snapshot_summary.csv")
    for _, row in snap_csv.iterrows():
        sid = row["source_snapshot_id"]
        sub = df[df["source_snapshot_id"] == sid]
        assert int(row["observations"]) == len(sub) == raw_audit["by_snapshot"][sid]["n_total"]
        assert int(row["reachable"]) == int(sub["_reach"].sum()) == raw_audit["by_snapshot"][sid]["n_reachable"]
        assert int(row["reachable_default_pq"]) == int((sub["_reach"] & sub["_pq"]).sum()) == raw_audit["by_snapshot"][sid]["n_default_pq"]


def test_pseudonymization_sanitization_and_cdn_preservation():
    """Verify zero hostnames, IPs, or custom org headers leak into master_dataset.csv and CDN unknown states are preserved."""
    df = pd.read_csv(MASTER_PATH, dtype=str, keep_default_na=False)
    assert "website_id" in df and "host" not in df and "org" not in df
    assert df["website_id"].str.startswith("site_").all()
    assert not df.duplicated(["source_snapshot_id", "website_id"]).any()

    raw_hosts = set()
    for path in scan_json_files():
        data = json.loads(path.read_text(encoding="utf-8"))
        for r in data["results"]:
            raw_hosts.add(r["host"].lower())

    for col in ("error_detail", "cert_validation_error", "http_server"):
        vals = df[col][df[col] != ""]
        assert not vals.str.lower().apply(lambda v: any(h in v for h in raw_hosts)).any(), f"Hostname leak in {col}"
        assert not vals.apply(lambda v: bool(IPV4_RE.search(v))).any(), f"IPv4 leak in {col}"
        assert not vals.apply(lambda v: bool(IPV6_RE.search(v))).any(), f"IPv6 leak in {col}"
    assert not df["http_server"].isin(REDACT_HTTP_SERVERS).any()

    allowed_cdn_states = {
        "cloudflare",
        "akamai",
        "cloudfront",
        "fastly",
        "other",
        "unknown_no_header_match",
        "unknown_head_failed",
        "unreachable",
    }
    assert set(df["http_cdn_status"].unique()).issubset(allowed_cdn_states)
    assert {"unknown_no_header_match", "unknown_head_failed", "unreachable"}.issubset(set(df["http_cdn_status"].unique()))
    assert (df["http_cdn_status"] == df.apply(classify_cdn_status, axis=1)).all()


def test_separated_security_dimensions_match_classifiers():
    """Verify default KEX, supported PQ, cert auth, and cert validity stay decoupled and accurate."""
    df = pd.read_csv(MASTER_PATH, keep_default_na=True, low_memory=False)
    assert (df["default_kex_status"] == df.apply(classify_default_kex, axis=1)).all()
    assert (df["supported_pq_status"] == df.apply(classify_pq_support, axis=1)).all()
    assert (df["cert_auth_status"] == df.apply(classify_cert_auth, axis=1)).all()
    assert (df["cert_validity_status"] == df.apply(classify_cert_validity, axis=1)).all()

    pq_invalid = df[(df["default_kex_status"] == "pq_hybrid_default") & (df["cert_validity_status"] != "valid")]
    assert len(pq_invalid) > 0
    assert (pq_invalid["grade"] == "F").all()


def test_missingness_bounds_and_exact_tests():
    """Verify Manski bounds invariants, exact contingency p-value, and Cochran's Q."""
    df = pd.read_csv(MASTER_PATH, keep_default_na=True, low_memory=False)
    df["_reachable"] = df["reachable"].map(truth)
    df["_default_pq"] = df["tls_default_group"].isin({"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"})

    snap_miss = pd.read_csv(RESULTS / "missingness_snapshot_comparison.csv")
    for _, row in snap_miss.iterrows():
        sub = df[df["source_snapshot_id"] == row["source_snapshot_id"]]
        recomp = summarize_group(sub, str(row["source_snapshot_id"]), "source_snapshot_id")
        assert abs(recomp["cc_pq_pct"] - row["cc_pq_pct"]) < 1e-6
        assert abs(recomp["manski_pq_low"] - row["manski_pq_low"]) < 1e-6
        assert abs(recomp["manski_pq_high"] - row["manski_pq_high"]) < 1e-6
        assert row["manski_pq_low"] <= row["cc_pq_pct"] <= row["manski_pq_high"]
        assert abs(row["manski_hndl_low"] - row["naive_zero_hndl_mean"]) < 1e-9

    msum = json.loads((RESULTS / "missingness_summary.json").read_text(encoding="utf-8"))
    assert msum["sector_missingness_cells_expected_lt_5"] == 7
    assert msum["sector_missingness_mc_exact_pvalue"] < 1e-4
    assert msum["longitudinal_cochran_q_dof"] == 6
    assert msum["longitudinal_cochran_q_pvalue"] < 1e-10


def test_sensitivity_formula_and_documented_scenarios():
    """Check the score formula and the shared deterministic scenario set."""
    assert compute_hndl_from_params("A+", "government", 25) == 0
    assert compute_hndl_from_params("B", "government", 25) == 30
    assert compute_hndl_from_params("C", "government", 25) == 100
    assert compute_hndl_from_params("C", "government", 50, shelf_cap_years=25.0) == 100
    assert compute_hndl_from_params("B", "media", 1, exposure_map={"B": 1.0}) == 10

    scen = pd.read_csv(RESULTS / "sensitivity_scenarios.csv")
    base = scen[scen["scenario_id"] == "baseline_upstream"].iloc[0]
    assert base["site_spearman_vs_baseline"] == 1.0
    assert base["sector_kendall_vs_baseline"] == 1.0
    assert len(scen) == 13
    assert scen["category"].value_counts().to_dict() == {
        "hypothetical_stress_test": 9,
        "literature_informed": 3,
        "baseline": 1,
    }

    ssum = json.loads((RESULTS / "sensitivity_summary.json").read_text(encoding="utf-8"))
    assert ssum["deterministic_scenarios_count"] == 13
    assert ssum["literature_informed_sector_stability"]["maximum_rank_shift"] <= 1
    assert ssum["literature_informed_sector_stability"]["minimum_kendall_tau_vs_baseline"] >= 0.95
    assert ssum["hypothetical_stress_test_results"]["maximum_rank_shift"] == 3


def test_temporal_cohort_and_clustering_invariants():
    """Verify closed 489-site panel invariants and primary vs cautionary clustering metrics."""
    traj = pd.read_csv(RESULTS / "temporal_cohort_trajectories.csv")
    for _, grp in traj.groupby("dimension"):
        assert int(grp["websites"].sum()) == 489

    cdn = pd.read_csv(RESULTS / "temporal_cdn_clustering.csv")
    assert int(cdn["reachable_sites"].sum()) == 446
    assert int(cdn["default_pq_sites"].sum()) == 276

    tsum = json.loads((RESULTS / "temporal_summary.json").read_text(encoding="utf-8"))
    cl = tsum["latest_cdn_clustering"]
    pr = cl["primary_5cdn_shared_srv_singletons"]
    assert pr["k_clusters"] > 200
    assert pr["deff"] >= 1.0
    assert cl["r2_sector_plus_cdn"] >= max(cl["r2_sector_only"], cl["r2_cdn_status_only"])
    assert cl["mcfadden_pseudo_r2_cdn_status_only"] > cl["mcfadden_pseudo_r2_sector_only"]


def test_framework_dimensions_and_coherent_envelopes():
    """Verify reported dimensions and scenario envelopes against the observed baseline."""
    bdown = pd.read_csv(RESULTS / "framework_dimension_breakdown.csv")
    for _, grp in bdown.groupby("dimension"):
        assert int(grp["websites"].sum()) == 489

    comp = pd.read_csv(RESULTS / "framework_comparison_sectors.csv")
    assert (comp["dim2_pqc_cert_pct_reach"] == 0.0).all()
    assert (comp["dim5_coherent_joint_low"] <= comp["orig_naive_hndl_mean"]).all()
    assert (comp["orig_naive_hndl_mean"] <= comp["dim5_coherent_joint_high"]).all()
    assert (comp["cc_coherent_scen_low"] <= comp["orig_cc_hndl_mean"]).all()
    assert (comp["orig_cc_hndl_mean"] <= comp["cc_coherent_scen_high"]).all()
    fsum = json.loads((RESULTS / "framework_summary.json").read_text(encoding="utf-8"))
    assert fsum["coherent_deterministic_scenarios"] == 13


def test_required_deliverables_exist():
    """Confirm all code, audit reports, result files, figures, and manuscript artifacts exist."""
    expected_files = [
        "data/dataset_pin.json",
        "data/pinned_scan.schema.json",
        "data/processed/master_dataset.csv",
        "data/processed/source_manifest.csv",
        "data/processed/validation_report.json",
        "scripts/missingness_analysis.py",
        "scripts/sensitivity_analysis.py",
        "scripts/temporal_analysis.py",
        "scripts/uncertainty_framework.py",
        "scripts/generate_figures.py",
        "scripts/verify_raw_recomputation.py",
        "results/raw_json_independent_audit.json",
        "results/pseudonymization_audit.json",
        "results/missingness_snapshot_comparison.csv",
        "results/missingness_sector_comparison.csv",
        "results/missingness_summary.json",
        "results/sensitivity_scenarios.csv",
        "results/sensitivity_sector_ranks.csv",
        "results/sensitivity_summary.json",
        "results/temporal_cohort_trajectories.csv",
        "results/temporal_transitions_by_snapshot.csv",
        "results/temporal_cdn_clustering.csv",
        "results/temporal_summary.json",
        "results/framework_comparison_sectors.csv",
        "results/framework_dimension_breakdown.csv",
        "results/framework_summary.json",
        "results/fig1_missingness_manski_bounds.png",
        "results/fig2_measurement_scenarios.png",
        "results/fig3_temporal_trajectories_and_clustering.png",
        "results/fig4_framework_uncertainty_comparison.png",
        "reports/literature_review.md",
        "reports/data_audit.md",
        "reports/potential_research_gaps.md",
        "reports/phase2_findings.md",
        "reports/research_contribution.md",
        "reports/limitations.md",
        "reports/final_scientific_audit.md",
        "reports/reference_verification.md",
        "reports/corrections_log.md",
        "reports/revision_audit.md",
        "INTERVIEW_GUIDE.md",
        "paper/main.tex",
        "paper/references.bib",
        "paper/preprint.pdf",
    ]
    for relative in expected_files:
        path = ROOT / relative
        assert path.is_file(), f"Missing deliverable: {relative}"
        if relative.endswith(".png") or relative.endswith(".pdf"):
            assert path.stat().st_size > 10_000, f"Empty/tiny visual/PDF: {relative}"
