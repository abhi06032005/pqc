# Phase 2 Empirical Findings: Uncertainty-Aware Post-Quantum Risk Scoring

## 1. Provenance, Reproducibility, and Privacy Fixes (Step 2)

1. **Dataset Pinning & Independent Upstream Verification (`data/dataset_pin.json`, `scripts/download_data.py`, `scripts/validate_data.py`):**
   - All 8 dated snapshots (`2026-10-21` through `2026-11-30`) and `latest.json` are pinned to upstream commit `5d6293e6c1ed91560cfeb0b385ef089a6c0ee633` (`JyotirmoyLaha/Q-Day-India`).
   - Direct SHA-256 verification against `git show <commit>:<source_path>` passes for 9/9 files (`pin_verified=True`, `upstream_git_verified=True`).
   - Independent hashing of upstream Go source files revealed that `scanner/internal/grade/grade.go` remained unchanged (`4a507d362d2b...`) across all 8 snapshots, whereas `scanner/internal/scan/scan.go` changed between `2026-10-21` (`a49bd69f...`) and `2026-10-22` (`46a851bf...`, commit `4bed984` adding timeout retries and `P1Compat` classical fallback) despite `scannerVersion` remaining `"1.0.0"`.
2. **Row-by-Row Recomputation (`tests/test_pipeline.py`):**
   - Recomputing `Grade()` and `HNDLRisk()` independently across all **3,918** observations yields **0** grade mismatches and **0** HNDL mismatches.
3. **Pseudonymization Audit & Sanitization (`results/pseudonymization_audit.json`, `scripts/preprocess.py`):**
   - Pre-sanitization processing of `master_dataset.csv` leaked **23 rows** with raw hostnames, **257 rows** with IPv4 addresses (including scanner internal runner IPs `10.138.29.94` / `10.1.0.*` and target server IPs), and **16 rows** with IPv6 addresses in `error_detail`; **11 rows** with raw SAN hostnames in `cert_validation_error`; and **88 rows** across **13 websites** with institution/service-identifying `http_server` banners (`BandhanBank_Cloud1/2`, `DigiLocker`, `IITGServer`, `IPPB`, `Jio Platforms Ltd`, `PayU`, `Unacademy`, etc.).
   - Sanitization eliminated **100%** of direct hostname, IP, and custom server leaks (`0` residual rows across all columns), while preserving raw JSON files untouched.
   - Structural limitation documented: `website_id` uses unsalted SHA-256 over lowercase hostnames (`570/570` invertible against the public upstream target roster), and quasi-identifiers `(sector, subsector, cert_issuer, cert_not_after, http_server, http_cdn_status)` uniquely single out **449 / 489 (91.82%)** sites in `2026-11-30` (**429 / 446 = 96.19%** of reachable sites on just `sector, subsector, cert_issuer, cert_not_after`). Therefore, only aggregate results are published.
4. **Preserved Unknown CDN & Decoupled Security Classifications (`scripts/common.py`):**
   - `http_cdn_status` separates `unknown_no_header_match` (`223` reachable in `2026-11-30`, `30.94%` PQ), `unknown_head_failed` (`16` reachable where HTTPS `HEAD` failed so CDN headers were unobservable, `56.25%` PQ), and `unreachable` (`43`), alongside `cloudfront` (`60`, `96.67%` PQ), `cloudflare` (`54`, `100.0%` PQ), `akamai` (`52`, `98.08%` PQ), `other` (`35`, `82.86%` PQ), and `fastly` (`6`, `100.0%` PQ).

---

## 2. Experiment A — Missing Measurement Uncertainty (`scripts/missingness_analysis.py`)

Across all 3,918 observations, **311 (7.94%)** are unreachable (`TIMEOUT`: 234, `TLS_FAIL`: 37, `DNS_FAIL`: 21, `REFUSED`: 19). Missingness is strongly **non-random** across both sectors ($\chi^2 = 82.041$, $\text{df} = 9$, $p = 6.35 \times 10^{-14}$ on `2026-11-30`) and snapshots ($\chi^2 = 25.941$, $\text{df} = 7$, $p = 5.16 \times 10^{-4}$).

### Key Findings
- **Latest Snapshot (`2026-11-30`, $n=489$, $446$ reachable, $43$ unreachable):**
  - Complete-case (CC) default PQ adoption: **61.88%** (95% Wilson CI `[57.29%, 66.27%]`), vs. sector-stratified IPW estimate **60.68%**.
  - Explicit unknown classification: **56.44%** observed PQ, **34.77%** observed classical, **8.79%** unknown.
  - Manski nonparametric identification bounds: **[56.44%, 65.24%]** (width **8.79 pp**).
  - HNDL mean score: CC = **22.73** (95% site-bootstrap CI `[19.68, 25.99]`), naive zero-risk encoding = **20.73** (`-2.00` downward bias), Manski HNDL interval = **[20.73, 28.14]**, IPW = **24.61**.
- **Severe Sectoral Distortion in `government` and `telecom`:**
  - `government` ($n=95$, **30.53% unreachable**): CC PQ = **45.46%**, Manski bounds = **[31.58%, 62.11%]** (width **30.53 pp**). Complete-case HNDL mean = **54.55** (`[42.42, 66.67]`), whereas naive zero-risk encoding drops the mean to **37.90** (**-16.65 point bias**) and doubles the apparent "zero-risk/safe" proportion from **31.58%** to **62.11%** (`+30.53 pp` inflation).
  - `telecom` ($n=15$, **26.67% unreachable**): CC PQ = **63.64%**, Manski bounds = **[46.67%, 73.33%]**, naive HNDL bias = **-3.49**.
  - **9 / 45 (20.0%)** sector pairs overlap in Manski PQ adoption bounds (e.g., `government` `[31.58%, 62.11%]` overlaps `banking` `[54.69%, 59.38%]`, `healthcare` `[57.89%, 63.16%]`, `telecom` `[46.67%, 73.33%]`, and `education` `[29.79%, 34.04%]`).
- **Scanner Vantage-Point Attrition Artifact (`2026-10-22` $\rightarrow$ `2026-10-26`):**
  - Between `2026-10-22` (local IST Windows execution, `2.66%` unreachable) and `2026-10-26` (GitHub Actions UTC Linux execution, `9.82%` unreachable), **38** sites became unreachable—**35 (92.1%)** of which were classical TLS (`15.56%` attrition among classical S2 sites vs. `1.20%` among PQ S2 sites; $\chi^2 = 31.381$, $p = 2.12 \times 10^{-8}$).
  - This non-ignorable attrition created an apparent **+5.32 pp** jump in complete-case PQ adoption (`52.73%` $\rightarrow$ `58.05%`) in four days, even though Manski bounds overlap (`[51.33%, 53.99%]` vs. `[52.35%, 62.17%]`). Only by `2026-11-30` do Manski bounds (`[56.44%, 65.24%]`) strictly separate from `2026-10-22`.

![Missingness and Manski bounds](../results/fig1_missingness_manski_bounds.png)

---

## 3. Experiment B — HNDL Risk Score Sensitivity (`scripts/sensitivity_analysis.py`)

Evaluating 13 deterministic scenarios and 2,000 joint Monte Carlo perturbations on the `2026-11-30` reachable cohort ($n=446$, including $172$ exposed sites with baseline $\text{HNDL} > 0$) plus $N=4,096$ Saltelli-Sobol variance decompositions reveals a **mixed pattern of robustness at the extremes and instability in magnitude and mid-tier priorities**:

### Key Findings
- **Absolute Score Sensitivity:** Mean reachable HNDL swings by **1.80x**, from **17.09** (halved shelf life) to **30.83** (classical certificate authentication penalty $e_{\text{cert}} = 0.25$).
- **Zero-Tie Inertia vs. Exposed-Site Sensitivity:** Because 274/446 (61.4%) sites score exactly `0` (`A/A+`), all-site rank correlations under shelf-life or sector-weight perturbations stay superficially near `1.0` ($\rho \ge 0.9988$). Removing zero ties (analyzing the 172 exposed sites) and testing joint parameter draws reduces exposed-site Spearman $\rho$ to median **0.9288** (5th–95th percentile `[0.8637, 0.9501]`) and Kendall $\tau$-b to median **0.8068** (`[0.7164, 0.8494]`). Including a modest classical certificate authentication penalty ($e_{\text{cert}} = 0.25$) drops all-site Kendall $\tau$-b to **0.7817** ($\rho = 0.8633$).
- **Sector Priority Stability:** Extreme sectors remain stable (`government` rank 1 [MC min 1, max 2]; `media` rank 10 [9, 10]; `ecommerce` rank 9 [8, 10]), yielding MC sector Kendall $\tau$-b median **0.8222** (`[0.6444, 0.9556]`). However, middle-tier sectors (`education` ranks 2–8, `telecom` 3–9, `payments` 3–8, `insurance` 3–8, `stock_broking` 4–8) shift across **4 to 6 rank positions**.
- **Grade-B Partial Credit Check (`2026-10-26` vs. `2026-11-30`):** In `2026-11-30`, Grade B has $n=0$ sites so $e(B)$ has zero effect (a negative/boundary result). In `2026-10-26` ($n_B = 7$), removing partial credit for non-default support ($e(B)=1.0$ vs. $0.3$) raises Grade B mean HNDL from **16.71** to **55.43** (`3.32x`), reducing exposed-site Kendall $\tau$-b to **0.9376**.
- **Sobol Global Variance Attribution (`all_reachable_mean_hndl`):** Variance is dominated by unmeasured structural choices—$\alpha$ (shelf-life vs. sector-weight balance, $S_i = 0.5682$, $S_{Ti} = 0.5849$), classical certificate authentication penalty ($S_i = 0.2177$, $S_{Ti} = 0.2602$), shelf-life scale ($S_i = 0.1209$, $S_{Ti} = 0.1630$), and sector-weight contrast ($S_i = 0.0664$, $S_{Ti} = 0.1050$).

![Sensitivity and Sobol indices](../results/fig2_hndl_sensitivity_and_sobol.png)

---

## 4. Experiment C — Temporal Stability and Infrastructure Clustering (`scripts/temporal_analysis.py`)

Tracking the closed panel of **489 websites** across 7 weekly snapshots (`2026-10-22` to `2026-11-30`, $3,423$ observations) highlights strong infrastructure clustering and non-trivial grade volatility:

### Key Findings
- **Reachability Stability:** **431 (88.14%)** sites were reachable in all 7 scans; **31 (6.34%)** were reachable once (**30 of 31** exclusively on `2026-10-22` before the GitHub Actions vantage shift, 20 in `government`); **19 (3.89%)** were intermittently reachable (2–6 scans); and **8 (1.64%)** were persistently unreachable (0/7).
- **PQ Trajectory Classification:** **242 (49.49%)** persistently negotiated PQ default; **172 (35.17%)** never negotiated PQ; **39 (7.98%)** had $\le 1$ reachable scan; **28 (5.73%)** showed monotonic `0->1` adoption; **6 (1.23%)** exhibited synchronized intermittent oscillation (`1->0->1`, all 6 behind `other` CDN flipping to classical simultaneously on `2026-10-26` and reverting on `2026-11-02`); and **2 (0.41%)** regressed monotonically (`1->0`).
- **Non-KEX Drivers of Grade Volatility:** Among reachable sites, **69** changed headline grade over 7 weeks, but only **36** involved a default KEX change. The remaining **33** sites changed grade without changing default KEX due to certificate validity flips (**17**), dedicated probe-support inconsistencies (**10**), legacy TLS flips (**1**), or combined non-KEX changes (**5**).
- **Severe Provider/CDN Clustering Violating Independence:**
  - In `2026-11-30`, `cloudflare` (`54/54`), `fastly` (`6/6`), `akamai` (`51/52`), `cloudfront` (`58/60`), and `other` (`29/35`) account for **198 / 276 (71.74%)** of all default-PQ endpoints.
  - One-way random-effects ICC across `http_cdn_status` is **0.5164** with Kish design effect **DEFF = 70.50**, shrinking effective sample size from $N = 446$ to **$N_{\text{eff}} = 6.33$** (CR1 cluster-robust SE `±18.81 pp` vs. naive `±2.30 pp`; across more granular edge-server clusters, $\text{ICC} = 0.5161$, $\text{DEFF} = 30.69$, $N_{\text{eff}} = 14.53$, CR1 SE `±11.71 pp`).
  - Explained variance ($R^2$) on default PQ negotiation: `http_cdn_status` alone explains **$R^2 = 0.4347$**, more than twice `sector` alone (**$R^2 = 0.1975$**; combined $R^2 = 0.4653$).
- **Vendor-Clustered Transitions:** **11 of 28 (39.29%)** upward `0->1` transitions occurred simultaneously on a single shared server/ADC banner (`volt-adc`, 10 on `2026-10-26` and 1 on `2026-11-02`). Excluding that single vendor reduces paired upward switches among 442 matched sites from 28 to 17 (vs. 2 down; naive $p = 8.68 \times 10^{-7} \rightarrow 7.29 \times 10^{-4}$), and edge-cluster bootstrapping widens the 95% CI on net gain (`+5.88 pp`) from `[3.62, 8.37] pp` to `[2.41, 14.00] pp`.

![Temporal trajectories and CDN clustering](../results/fig3_temporal_trajectories_and_clustering.png)

---

## 5. Experiment D — Five-Dimension Uncertainty Framework vs. Original Scoring (`scripts/uncertainty_framework.py`)

Decoupling readiness into (1) observed KEX readiness, (2) authentication readiness, (3) measurement completeness, (4) temporal consistency, and (5) joint missingness-and-parameter HNDL intervals exposes multiple structural conflations in the original single-score outputs (`2026-11-30`, $n=489$):

1. **Certificate Gate Conflation:** **2** reachable sites negotiating `X25519MLKEM768` by default received `grade = F` (equivalent HNDL exposure `1.0` as TLS 1.0 sites) solely due to invalid certificates.
2. **Hidden Classical Authentication Gap:** **274 / 274 (100%)** of sites graded `A`/`A+` still rely entirely on classical RSA/ECDSA certificates (`0.0%` PQC authentication), and **197 / 274 (71.90%)** terminate at a detected CDN edge rather than verified origin infrastructure.
3. **Zero-Risk Sentinel Misclassification:** **43** unreachable websites were stored with `hndlRisk = 0`, identical to `A`/`A+` sites.
4. **Spurious Sector Precision:** Once both non-ignorable missingness bounds and parametric HNDL ensemble intervals are propagated into Dimension 5, **32 / 45 (71.11%)** pairwise sector priority comparisons overlap (`government` `[24.25, 76.32]`, `healthcare` `[23.58, 56.58]`, `banking` `[16.25, 50.62]`, `telecom` `[5.33, 46.87]`, `education` `[13.19, 38.36]`, `payments` `[7.47, 30.13]`, `insurance` `[10.05, 30.44]`, `stock_broking` `[7.78, 26.83]`). Only extreme high-risk vs. low-risk (`ecommerce` `[0.90, 8.55]`, `media` `[0.32, 5.29]`) pairs remain strictly separated.

![Original vs 5D uncertainty framework](../results/fig4_framework_uncertainty_comparison.png)
