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
    PROCESSED,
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
        # Independently check raw bytes directly against upstream Git commit objects
        pin = json.loads(PIN_PATH.read_text(encoding="utf-8"))
        for entry in pin["snapshots"]:
            git_bytes = subprocess.check_output(
                ["git", "-C", str(REPO), "show", f"{entry['commit_sha']}:{entry['source_path']}"]
            )
            disk_bytes = (ROOT / entry["raw_file"]).read_bytes()
            assert hashlib.sha256(git_bytes).hexdigest() == hashlib.sha256(disk_bytes).hexdigest()


def test_recomputed_grades_and_hndl_match_upstream_row_by_row():
    """Independently recompute Grade() and HNDLRisk() across all 3,918 rows (no pre-saved stat trust)."""
    df = pd.read_csv(MASTER_PATH, keep_default_na=True, low_memory=False)
    assert len(df) == 3918
    recomputed_g = df.apply(recompute_grade, axis=1)
    recomputed_r = df.apply(recompute_hndl, axis=1)
    assert (df["grade"].fillna("<null>") == recomputed_g.fillna("<null>")).all()
    assert (pd.to_numeric(df["hndl_risk"], errors="coerce") == recomputed_r).all()

    # Independently recompute from raw JSON files too
    for path in scan_json_files():
        data = json.loads(path.read_text(encoding="utf-8"))
        for r in data["results"]:
            if not r["reachable"]:
                assert r["grade"] is None
                assert r["hndlRisk"] == 0
            else:
                expected_row = {
                    "reachable": r["reachable"],
                    "tls_max_version": r["tls"]["maxVersion"],
                    "cert_valid": r["cert"]["valid"],
                    "tls_default_group": r["tls"]["defaultGroup"],
                    "tls_pq_x25519mlkem768": r["tls"]["pqHybrid"].get("x25519mlkem768"),
                    "tls_pq_secp256r1mlkem768": r["tls"]["pqHybrid"].get("secp256r1mlkem768"),
                    "tls_pq_secp384r1mlkem1024": r["tls"]["pqHybrid"].get("secp384r1mlkem1024"),
                    "tls_legacy_enabled": r["tls"]["legacyEnabled"],
                    "probe_tls13_ok": r["probes"]["tls13"]["ok"],
                    "sector": r["sector"],
                    "shelf_life_years": r["shelfLifeYears"],
                }
                assert recompute_grade(expected_row) == r["grade"]
                assert recompute_hndl(expected_row) == r["hndlRisk"]


def test_saved_exploratory_statistics_match_direct_recomputation():
    """Recompute key metrics from master_dataset.csv and assert equality with saved outputs."""
    df = pd.read_csv(MASTER_PATH, keep_default_na=True, low_memory=False)
    df["_reach"] = df["reachable"].map(truth)
    df["_pq"] = df["tls_default_group"].isin({"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"})
    saved = json.loads((RESULTS / "exploratory_statistics.json").read_text(encoding="utf-8"))

    assert saved["observations"] == len(df)
    assert saved["unique_websites"] == int(df["website_id"].nunique())
    assert saved["snapshots"] == int(df["source_snapshot_id"].nunique())
    assert saved["unreachable_observations"] == int((~df["_reach"]).sum())

    latest = df[df["source_snapshot_id"] == saved["latest_snapshot_id"]]
    recomputed_latest_pq_pct = 100.0 * float(latest["_pq"].sum()) / float(latest["_reach"].sum())
    assert abs(saved["latest_default_pq_pct_reachable"] - recomputed_latest_pq_pct) < 1e-9

    snap_csv = pd.read_csv(RESULTS / "snapshot_summary.csv")
    for _, row in snap_csv.iterrows():
        sub = df[df["source_snapshot_id"] == row["source_snapshot_id"]]
        assert int(row["observations"]) == len(sub)
        assert int(row["reachable"]) == int(sub["_reach"].sum())
        assert int(row["reachable_default_pq"]) == int((sub["_reach"] & sub["_pq"]).sum())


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

    # Check CDN preservation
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
    assert "unknown_no_header_match" in set(df["http_cdn_status"].unique())
    assert "unknown_head_failed" in set(df["http_cdn_status"].unique())
    assert "unreachable" in set(df["http_cdn_status"].unique())

    recomputed_cdn = df.apply(classify_cdn_status, axis=1)
    assert (df["http_cdn_status"] == recomputed_cdn).all()


def test_separated_security_dimensions_match_classifiers():
    """Verify default KEX, supported PQ, cert auth, and cert validity stay decoupled and accurate."""
    df = pd.read_csv(MASTER_PATH, keep_default_na=True, low_memory=False)
    assert (df["default_kex_status"] == df.apply(classify_default_kex, axis=1)).all()
    assert (df["supported_pq_status"] == df.apply(classify_pq_support, axis=1)).all()
    assert (df["cert_auth_status"] == df.apply(classify_cert_auth, axis=1)).all()
    assert (df["cert_validity_status"] == df.apply(classify_cert_validity, axis=1)).all()

    # Verify PQ-default with invalid cert is captured separately
    pq_invalid = df[(df["default_kex_status"] == "pq_hybrid_default") & (df["cert_validity_status"] != "valid")]
    assert len(pq_invalid) > 0
    assert (pq_invalid["grade"] == "F").all()


def test_missingness_bounds_and_recomputation():
    """Verify Manski bounds mathematical invariants and recompute snapshot missingness comparisons."""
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
        assert abs(recomp["naive_zero_hndl_mean"] - row["naive_zero_hndl_mean"]) < 1e-6
        assert row["manski_pq_low"] <= row["cc_pq_pct"] <= row["manski_pq_high"]
        assert abs(row["manski_hndl_low"] - row["naive_zero_hndl_mean"]) < 1e-9
        assert row["manski_hndl_low"] <= row["cc_hndl_mean"] <= row["manski_hndl_high"] or row["n_unreachable"] > 0


def test_sensitivity_formula_and_sobol_bounds():
    """Unit-test generalized HNDL formula edge cases and verify sensitivity outputs."""
    assert compute_hndl_from_params("A+", "government", 25) == 0
    assert compute_hndl_from_params("B", "government", 25) == 30
    assert compute_hndl_from_params("C", "government", 25) == 100
    assert compute_hndl_from_params("C", "government", 50, shelf_cap_years=25.0) == 100
    assert compute_hndl_from_params("B", "media", 1, exposure_map={"B": 1.0}) == 10

    scen = pd.read_csv(RESULTS / "sensitivity_scenarios.csv")
    base = scen[scen["scenario_id"] == "baseline_upstream"].iloc[0]
    assert base["site_spearman_rho_all"] == 1.0
    assert base["sector_kendall_tau"] == 1.0
    assert base["top50_jaccard"] == 1.0

    sobol = pd.read_csv(RESULTS / "sensitivity_sobol_indices.csv")
    assert (sobol["total_order_STi"] >= -0.01).all()
    all_sum_si = sobol[sobol["output_quantity"] == "all_reachable_mean_hndl"]["first_order_Si"].sum()
    assert 0.85 <= all_sum_si <= 1.10


def test_temporal_cohort_and_clustering_invariants():
    """Verify closed 489-site panel invariants and CDN clustering math."""
    traj = pd.read_csv(RESULTS / "temporal_cohort_trajectories.csv")
    for _, grp in traj.groupby("dimension"):
        assert int(grp["websites"].sum()) == 489

    cdn = pd.read_csv(RESULTS / "temporal_cdn_clustering.csv")
    assert int(cdn["reachable_sites"].sum()) == 446
    assert int(cdn["default_pq_sites"].sum()) == 276

    tsum = json.loads((RESULTS / "temporal_summary.json").read_text(encoding="utf-8"))
    cl = tsum["latest_cdn_clustering"]
    assert cl["deff_by_http_cdn_status"] >= 1.0
    assert cl["r2_sector_plus_cdn"] >= max(cl["r2_sector_only"], cl["r2_cdn_status_only"])


def test_framework_dimensions_and_interval_consistency():
    """Verify 5D framework dimensions sum cleanly and HNDL intervals bracket naive baseline."""
    bdown = pd.read_csv(RESULTS / "framework_dimension_breakdown.csv")
    for _, grp in bdown.groupby("dimension"):
        assert int(grp["websites"].sum()) == 489

    comp = pd.read_csv(RESULTS / "framework_comparison_sectors.csv")
    assert (comp["dim2_pqc_cert_pct_reach"] == 0.0).all()
    assert (comp["dim5_joint_hndl_low"] <= comp["orig_naive_hndl_mean"]).all()
    assert (comp["orig_naive_hndl_mean"] <= comp["dim5_joint_hndl_high"]).all()
    assert (comp["dim5_joint_hndl_low"] <= comp["dim5_joint_hndl_high"]).all()


def test_required_phase1_and_phase2_deliverables_exist():
    """Confirm all Phase 1 and Phase 2 scripts, data artifacts, figures, and reports exist."""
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
        "results/pseudonymization_audit.json",
        "results/missingness_snapshot_comparison.csv",
        "results/missingness_sector_comparison.csv",
        "results/missingness_summary.json",
        "results/sensitivity_scenarios.csv",
        "results/sensitivity_sector_ranks.csv",
        "results/sensitivity_sobol_indices.csv",
        "results/sensitivity_summary.json",
        "results/temporal_cohort_trajectories.csv",
        "results/temporal_transitions_by_snapshot.csv",
        "results/temporal_cdn_clustering.csv",
        "results/temporal_summary.json",
        "results/framework_comparison_sectors.csv",
        "results/framework_dimension_breakdown.csv",
        "results/framework_summary.json",
        "results/fig1_missingness_manski_bounds.png",
        "results/fig2_hndl_sensitivity_and_sobol.png",
        "results/fig3_temporal_trajectories_and_clustering.png",
        "results/fig4_framework_uncertainty_comparison.png",
        "reports/literature_review.md",
        "reports/data_audit.md",
        "reports/potential_research_gaps.md",
        "reports/phase2_findings.md",
        "reports/research_contribution.md",
        "reports/limitations.md",
    ]
    for relative in expected_files:
        path = ROOT / relative
        assert path.is_file(), f"Missing deliverable: {relative}"
        if relative.endswith(".png"):
            assert path.stat().st_size > 10_000, f"Empty/tiny PNG: {relative}"
