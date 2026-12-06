from __future__ import annotations

import hashlib
import json

import pandas as pd

from scripts.common import MASTER_PATH, PROCESSED, scan_json_files
from scripts.validate_data import validate_snapshots

def test_snapshots_pass_upstream_schema_and_uniqueness():
    assert scan_json_files()
    assert validate_snapshots() == []

def test_source_manifest_checksums_and_commits_are_present():
    manifest = pd.read_csv(PROCESSED / "source_manifest.csv", dtype=str).fillna("")
    dated = manifest[manifest.record_type == "dated_snapshot"]
    assert len(dated) == len(scan_json_files())
    for row in dated.to_dict("records"):
        path = PROCESSED.parent.parent / row["raw_file"]
        assert path.is_file()
        assert hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"]
        assert len(row["commit_sha"]) == 40
        assert row["measurement_timestamp"] and row["source_url"]

def test_processed_rows_are_pseudonymous_and_complete():
    df = pd.read_csv(MASTER_PATH, keep_default_na=True, low_memory=False)
    assert "website_id" in df and "host" not in df and "org" not in df
    assert df["website_id"].str.startswith("site_").all()
    assert df["website_id"].nunique() > 0
    assert not df.duplicated(["source_snapshot_id", "website_id"]).any()
    assert (df["snapshot_label_date"] == df["source_snapshot_id"]).all()

def test_recomputed_grades_and_risks_match_source_implementation():
    stats = json.loads((PROCESSED.parent.parent / "results" / "exploratory_statistics.json").read_text(encoding="utf-8"))
    assert stats["grade_mismatches"] == 0
    assert stats["hndl_mismatches"] == 0

def test_unreachable_is_missing_grade_not_zero_risk_evidence():
    for path in scan_json_files():
        data = json.loads(path.read_text(encoding="utf-8"))
        unreachable = [r for r in data["results"] if not r["reachable"]]
        assert all(r["grade"] is None for r in unreachable)
        # Upstream encodes the non-applicable HNDL value as zero; analysis must
        # preserve reachability as status and mask these rows.
        assert all(r["hndlRisk"] == 0 for r in unreachable)

def test_required_deliverables_exist_after_pipeline():
    for relative in [
        "data/processed/master_dataset.csv", "data/processed/source_manifest.csv",
        "results/data_dictionary.csv", "results/missing_data_report.csv",
        "results/failed_measurement_reasons.csv",
        "results/snapshot_summary.csv", "reports/data_audit.md",
        "reports/potential_research_gaps.md", "results/pqc_adoption_trend.png",
    ]:
        assert (PROCESSED.parent.parent / relative).is_file(), relative
