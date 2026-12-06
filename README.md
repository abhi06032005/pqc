# Uncertainty in Post-Quantum Readiness Assessment: A Longitudinal Audit of India's Public TLS Infrastructure

Research repository auditing the reliability, missing-data uncertainty, parametric sensitivity, and provider-clustered temporal dynamics of public post-quantum TLS readiness and Harvest Now, Decrypt Later (HNDL) risk scoring on the pinned [Q-Day India](https://github.com/JyotirmoyLaha/Q-Day-India) dataset (3,918 observations across 570 websites and 8 snapshots). This workspace never invokes the scanner or probes live websites.

## Repository Layout

- `paper/`: LaTeX preprint manuscript (`main.tex`), verified BibTeX (`references.bib`), and compiled PDF (`preprint.pdf`).
- `data/dataset_pin.json` & `data/pinned_scan.schema.json`: pinned upstream commit hashes (`5d6293e6c1ed91560cfeb0b385ef089a6c0ee633`), schema, and SHA-256 checksums.
- `data/raw/` & `data/processed/`: preserved upstream JSON snapshots and sanitized tabular dataset (`master_dataset.csv`, `source_manifest.csv`, `validation_report.json`). *Privacy note:* while upstream CC BY 4.0 snapshots remain preserved in prior commits without rewriting history, external archival preprint releases should redistribute only `dataset_pin.json`, `scripts/download_data.py`, and aggregate `results/`/`reports/` (excluding raw/site-level rosters).
- `scripts/`:
  - Core & provenance: `common.py`, `download_data.py`, `validate_data.py`, `preprocess.py`, `explore.py`, `verify_raw_recomputation.py`.
  - Statistical & sensitivity experiments: `missingness_analysis.py`, `sensitivity_analysis.py`, `temporal_analysis.py`, `uncertainty_framework.py`, `generate_figures.py`.
- `results/`: aggregate CSV/JSON tables, `raw_json_independent_audit.json`, `pseudonymization_audit.json`, and 300-DPI figures (`fig1_*`–`fig4_*`).
- `reports/`: `literature_review.md`, `reference_verification.md`, `corrections_log.md`, `final_scientific_audit.md`, `phase2_findings.md`, `research_contribution.md`, `limitations.md`, `data_audit.md`, `potential_research_gaps.md`.
- `tests/test_pipeline.py`: automated recomputation, provenance, sanitization, and statistical invariant checks.

## Reproduce from a Clean Environment

Python 3.13+ recommended (exact pinned dependencies in `requirements.txt`, fixed RNG seed `20261206` across all scripts):

```bash
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
python -m scripts.download_data
python -m scripts.validate_data
python -m scripts.preprocess
python -m scripts.explore
python -m scripts.verify_raw_recomputation
python -m scripts.missingness_analysis
python -m scripts.sensitivity_analysis
python -m scripts.temporal_analysis
python -m scripts.uncertainty_framework
python -m scripts.generate_figures
python -m pytest -v
```
