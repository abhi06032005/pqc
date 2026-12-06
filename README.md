# Uncertainty-Aware Post-Quantum Risk Scoring: India's Digital Infrastructure

Research workspace investigating whether public post-quantum TLS readiness and Harvest Now, Decrypt Later (HNDL) risk assessments remain reliable under non-ignorable measurement missingness, alternative scoring assumptions, and longitudinal infrastructure clustering. Built on the pinned public [Q-Day India](https://github.com/JyotirmoyLaha/Q-Day-India) dataset (3,918 observations across 570 websites and 8 snapshots). This workspace never invokes the upstream scanner or probes live websites.

## Contents

- `data/dataset_pin.json` & `data/pinned_scan.schema.json`: pinned upstream commit hashes (`5d6293e6c1ed91560cfeb0b385ef089a6c0ee633`) and SHA-256 checksums for strict reproducibility.
- `data/raw/`: byte-for-byte preserved snapshot files recovered from pinned commits (untouched original records).
- `data/processed/master_dataset.csv`: sanitized longitudinal observation table with direct hostname/IP/org-banner leaks redacted, explicit `http_cdn_status`, and decoupled security dimensions (`default_kex_status`, `supported_pq_status`, `cert_auth_status`, `cert_validity_status`).
- `data/processed/source_manifest.csv` & `validation_report.json`: upstream provenance, `grade.go` / `scan.go` hashes, and schema/Git verification status.
- `scripts/`:
  - Phase 1 pipeline: `common.py`, `download_data.py`, `validate_data.py`, `preprocess.py`, `explore.py`.
  - Phase 2 experiments & plots: `missingness_analysis.py`, `sensitivity_analysis.py`, `temporal_analysis.py`, `uncertainty_framework.py`, `generate_figures.py`.
- `results/`: aggregate CSV summaries, JSON statistical outputs, `pseudonymization_audit.json`, and publication-quality PNG figures (`fig1_*` to `fig4_*`).
- `reports/`: `literature_review.md`, `data_audit.md`, `potential_research_gaps.md`, `phase2_findings.md`, `research_contribution.md`, and `limitations.md`.
- `tests/test_pipeline.py`: recomputation, provenance, sanitization, and Phase 2 invariant tests.

Upstream scanner and grading code are MIT licensed; upstream scan JSON data in `data/raw/` are licensed CC BY 4.0. Only aggregate findings are published; raw `website_id` digests are unsalted SHA-256 hashes over a public target list and must not be published alongside site-level rosters.

## Reproduce

Python 3.10+ is recommended. From `pqc-readiness-research/`:

```bash
py -3 -m pip install -r requirements.txt
py -3 -m scripts.download_data
py -3 -m scripts.validate_data
py -3 -m scripts.preprocess
py -3 -m scripts.explore
py -3 -m scripts.missingness_analysis
py -3 -m scripts.sensitivity_analysis
py -3 -m scripts.temporal_analysis
py -3 -m scripts.uncertainty_framework
py -3 -m scripts.generate_figures
py -3 -m pytest -v
```
