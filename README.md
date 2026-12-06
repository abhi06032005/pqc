# Uncertainty in Post-Quantum Readiness Assessment: A Longitudinal Audit of India's Public TLS Infrastructure

## What This Project Does

Public dashboards track how prepared websites are for **post-quantum cryptography (PQC)**—new encryption math built to resist future quantum computers. Many trackers turn TLS connection scans into simple letter grades (`A+` through `F`) and a **Harvest Now, Decrypt Later (HNDL)** score (0–100) so organizations know which sectors to fix first.

This repository audits whether those grades, scores, and sector rankings hold up when we examine missing scan results, formula assumptions, and shared cloud hosting providers. We analyze **3,918 public TLS scan records across 570 websites over 39 days** (8 weekly snapshots, October 21 to November 30, 2026) from the pinned [Q-Day India](https://github.com/JyotirmoyLaha/Q-Day-India) dataset. We never run live scans or probe active websites.

## Background in Plain Terms

When a browser connects over HTTPS/TLS, two separate protections happen:
1. **Key exchange (protects confidentiality today):** Browser and server agree on a temporary session key. Because attackers can record encrypted traffic today and decrypt it years later when a capable quantum computer exists (*Harvest Now, Decrypt Later*), hybrid post-quantum key exchange (`X25519MLKEM768`) protects passive traffic right away—if enabled by default.
2. **Digital certificates (protects identity in the future):** Servers prove who they are with classical RSA or ECDSA certificates. Classical certificates are **not** broken today and cannot be used to decrypt old recorded traffic, though they will eventually need post-quantum signatures before quantum computers operate in real time.

External HTTPS scans also measure only a website's public front door (often a Content Delivery Network proxy), not internal networks, email servers, or how long organizations actually retain data.

## Main Findings

1. **Upstream math is exact, but silent schema zeros can mislead downstream analysts (`verify_raw_recomputation.py`):**
   - Independent Python recomputation directly from the raw JSON files matches Q-Day India's scoring rules row-by-row with **0 mismatches across all 3,918 records**.
   - While the Q-Day India website cleanly hides risk gauges when a scan fails (`grade = null`), raw JSON files store a non-nullable integer `hndlRisk: 0` for unreachable targets. Any secondary analysis that averages `hndlRisk` without filtering on `reachable = true` mistakes failed scans for zero risk.
   - An unversioned update to the scanner probe file (`scan.go`) occurred between Snapshot 1 and Snapshot 2 while `scannerVersion` stayed `"1.0.0"`.

2. **Missing scans are not random, overlapping 9 of 45 sector pairs (`missingness_analysis.py`):**
   - Overall, **7.94%** (311/3,918) of scan attempts failed, rising to **30.53%** in `government` and **26.67%** in `telecom` on 2026-11-30 (Monte Carlo exact $p = 1.00 \times 10^{-5}$; closed-panel Cochran's $Q = 105.23$, $p = 2.03 \times 10^{-20}$).
   - Rejecting Missing Completely At Random (MCAR) does not tell us whether failures depend on sector (MAR) or hidden server weaknesses (MNAR). Worst-to-best **Manski identification bounds** show `government` adoption lies anywhere between **31.58% and 62.11%**, overlapping 9 of 45 sector pairs.
   - Accidentally including `hndlRisk: 0` placeholders lowers average `government` HNDL risk by **16.65 points** (54.55 to 37.89).

3. **Unmeasured formula weights drive HNDL variance more than subtle TLS details (`sensitivity_analysis.py`):**
   - Across 13 consistent scoring scenarios, average HNDL risk shifts **1.80x** (17.09 to 30.83). Over 61% of sites score exactly 0 (`A/A+`), hiding rank movement among the 172 at-risk websites.
   - Converged Sobol sensitivity indices (`n = 4,096`) show that **57.33%** of score variance (`S_Ti`) comes from the analyst weight $\alpha$ balancing shelf life against sector weight, followed by hypothetical certificate penalties (`25.26%`) and shelf-life scaling (`15.49%`).
   - Top (`government`) and bottom (`ecommerce`, `media`) sector priorities stay stable across parameter changes, while mid-tier sectors swing by 4–6 rank positions.

4. **Shared cloud CDNs drive most adoption and shrink the effective sample size (`temporal_analysis.py`):**
   - Five major CDN groups deliver **71.74%** (198/276) of default post-quantum endpoints on 2026-11-30 (`cloudflare`: 54/54; `fastly`: 6/6; `akamai`: 51/52; `cloudfront`: 58/60; `other`: 29/35), whereas unclassified origins sit at **30.94%** (69/223).
   - Because shared edges update customers together (`ICC = 0.8003`, `DEFF = 19.794`), our 446 reachable websites behave like only **~22.5 independent observations**, widening the 95% confidence interval on overall adoption from ±4.5 pp to **[45.55%, 78.22%]** (SE ±8.29 pp).
   - Nearly 40% (11/28) of sites gaining PQC over the 7-week stable panel shared a single `volt-adc` proxy banner, and 33 of 69 letter-grade changes happened without any change in key exchange.

5. **Separating five dimensions improves clarity (`uncertainty_framework.py`):**
   - Splitting key exchange, certificate authentication (**0%** PQC across all 3,607 reachable scans), scan completeness, weekly consistency, and consistent scenario bounds exposes two `F`-graded websites that already negotiate PQ key exchange (failing only certificate checks).
   - Across 45 sector pairs under identical global parameter assumptions, **51.11% (23/45)** have overlapping parameter envelopes, **24.44% (11/45)** reverse rank inside consistent scenarios, and **57.78% (26/45)** overlap once missing-scan bounds are included. Separating dimensions improves reporting transparency without claiming improved predictive accuracy for security breaches.

## Repository Layout

- `paper/`: Accessible academic preprint (`main.tex`, `references.bib`, and compiled `preprint.pdf`).
- `data/`: Pinned upstream commit & SHA-256 manifest (`dataset_pin.json`, `pinned_scan.schema.json`), preserved upstream snapshots (`raw/`), and sanitized tabular dataset (`processed/master_dataset.csv`).
- `scripts/`: Verification and analysis scripts (`verify_raw_recomputation.py`, `missingness_analysis.py`, `sensitivity_analysis.py`, `temporal_analysis.py`, `uncertainty_framework.py`, `generate_figures.py`, etc.).
- `results/`: Aggregate tables, JSON summaries, `pseudonymization_audit.json`, `raw_json_independent_audit.json`, and figures (`fig1_*`–`fig4_*`).
- `reports/`: Scientific audit (`final_scientific_audit.md`), live-verified bibliography audit (`reference_verification.md`), `corrections_log.md`, `literature_review.md`, `phase2_findings.md`, and `limitations.md`.
- `tests/`: Automated pytest checks (`test_pipeline.py`) recomputing all numbers and verifying invariants.

## Reproduce from a Clean Environment

Tested on Python `3.13.7` with pinned dependencies in `requirements.txt` and fixed random seed `20261206`:

```bash
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
python -m scripts.download_data
python -m scripts.validate_data
python -m scripts.preprocess
python -m scripts.verify_raw_recomputation
python -m scripts.missingness_analysis
python -m scripts.sensitivity_analysis
python -m scripts.temporal_analysis
python -m scripts.uncertainty_framework
python -m scripts.generate_figures
python -m pytest -v
```

## Privacy and Limitations Note

- Zero live website probing was performed. Sanitization in `scripts/preprocess.py` removes leaked IP addresses, hostnames, and org banners from `master_dataset.csv` (`0` direct leaks remaining), though `website_id` uses unsalted SHA-256 over a public roster and `91.82%` of latest-snapshot rows have unique attribute combinations. Published reports and paper tables therefore contain strictly aggregate sector and cluster results.
- While upstream CC BY 4.0 raw snapshots remain preserved in prior commits without rewriting Git history, public archival releases companion to the paper should redistribute only `dataset_pin.json`, retrieval/verification code, and aggregate outputs.
- Results describe a curated 489-site non-probability roster over 39 days using sector-constant retention assumptions (`shelfLifeYears`) and cannot be generalized to all websites in India.
