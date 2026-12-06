# Phase 2 Empirical Findings (Post-Audit Corrected)

## 1. Provenance, Recomputation, and Privacy Fixes

1. **Dataset Pinning & Independent Raw-JSON Recomputation (`data/dataset_pin.json`, `scripts/verify_raw_recomputation.py`):**
   - All 8 dated snapshots (`2026-10-21` to `2026-11-30`) and `latest.json` match `data/dataset_pin.json`, `source_manifest.csv`, and upstream `git show` blobs at pinned HEAD `5d6293e6c1ed91560cfeb0b385ef089a6c0ee633` (`pin_verified=True`, `upstream_git_verified=True`).
   - `scanner/internal/grade/grade.go` remained unchanged (`4a507d362d2b...`) across all 8 commits, whereas `scanner/internal/scan/scan.go` changed between `2026-10-21` (`a49bd69f...`) and `2026-10-22` (`46a851bf...`, adding timeout retries and `P1Compat`) while `scannerVersion` remained `"1.0.0"`.
   - Direct recomputation from `data/raw/*.json` and `master_dataset.csv` yields **0** grade mismatches and **0** HNDL mismatches across all **3,918** observations.
2. **Pseudonymization Audit & Sanitization (`results/pseudonymization_audit.json`, `scripts/preprocess.py`):**
   - Pre-sanitization processing leaked `23` raw hostname rows, `257` IPv4 rows, and `16` IPv6 rows in `error_detail`; `11` raw SAN hostname rows in `cert_validation_error`; and `88` org-identifying `http_server` rows across `13` sites. Sanitization reduces all direct leaks in `master_dataset.csv` to `0`, while unsalted `website_id` digests and `91.82%` unique quasi-identifiers require aggregate-only publication.
3. **Preserved Unknown CDN & Upstream Dashboard Verification (`scripts/common.py`):**
   - `http_cdn_status` separates `unknown_no_header_match` (`223` in `2026-11-30`, `30.94%` PQ), `unknown_head_failed` (`16`, `56.25%` PQ), and `unreachable` (`43`), alongside `cloudfront` (`60`, `96.67%`), `cloudflare` (`54`, `100.0%`), `akamai` (`52`, `98.08%`), `other` (`35`, `82.86%`), and `fastly` (`6`, `100.0%`).
   - Direct audit of `apps/web` confirms the upstream web UI properly hides `RiskMeter` and excludes ungraded (`grade === null`) sites from report averages; the `hndlRisk=0` value in raw JSON is a schema non-nullable integer convention posing a secondary-analysis hazard only if downstream users omit reachability filtering.

---

## 2. Experiment A — Missing Measurement Uncertainty (`scripts/missingness_analysis.py`)

- Across all 3,918 observations, **311 (7.94%)** are unreachable (`TIMEOUT`: 234, `TLS_FAIL`: 37, `DNS_FAIL`: 21, `REFUSED`: 19).
- **Exact & Repeated-Measures Hypothesis Tests:** On `2026-11-30`, `7 / 20` cells in `sector x reachable` have expected counts `< 5` ($\min E = 1.32$); a 100,000-resample Monte Carlo exact contingency test rejects MCAR across sectors ($p = 1.00 \times 10^{-5}$). Across the 7-snapshot closed panel ($n=489$), Cochran's $Q = 105.225$ ($\text{df}=6$, $p = 2.03 \times 10^{-20}$) establishes significant longitudinal variation in reachability.
- **MCAR vs. MAR/MNAR:** Between `2026-10-22` and `2026-10-26`, `38` sites became unreachable vs. `3` newly reachable (exact McNemar $p = 1.05 \times 10^{-8}$), with `15.56%` attrition among previously classical S2 sites vs. `1.20%` among previously PQ-default S2 sites (Fisher's exact $\text{OR} = 0.0657$, $p = 1.75 \times 10^{-9}$). These tests reject **MCAR**, showing missingness depends on observed sector and baseline TLS state; because observed data alone cannot distinguish MAR from MNAR (Little & Rubin, 2019), we report **Manski (1990) worst/best-case identification bounds** valid under both mechanisms alongside complete-case 95% Wilson/bootstrap CIs.
- **Observational Execution-Shift Association:** Commit timezones (`+05:30` vs. `Z`), OS socket messages (`wsarecv` vs. `connection reset`), and internal runner IPs (`10.138.29.94` vs. `10.1.0.*`) reflect a scanner execution-environment shift between `2026-10-22` and `2026-10-26` (with identical `scan.go`), co-occurring with an apparent `+5.32 pp` CC jump (`52.73%` $\rightarrow$ `58.05%`) inside overlapping Manski bounds (`[51.33%, 53.99%]` vs. `[52.35%, 62.17%]`). Because concurrent target/network confounders are unobserved, causality is not claimed.
- **Sector Distortions (`2026-11-30`):** Overall CC PQ = `61.88%` (Wilson CI `[57.29%, 66.27%]`), Manski bounds = `[56.44%, 65.24%]`; CC HNDL = `22.73` (`[19.68, 25.99]`) vs. naive `hndlRisk=0` mean = `20.73` vs. Manski HNDL = `[20.73, 28.14]`. In `government` (`30.53%` unreachable), Manski PQ spans `[31.58%, 62.11%]` (overlapping `banking`, `healthcare`, `telecom`, and `education`), naive zero-inclusive HNDL drops from `54.55` to `37.90` (`-16.65` bias), and treating `hndlRisk=0` as safe doubles apparent safety from `31.58%` to `62.11%`. `9 / 45` sector pairs overlap in Manski PQ bounds.

![Missingness and Manski bounds](../results/fig1_missingness_manski_bounds.png)

---

## 3. Experiment B — Risk Score Sensitivity & QMC Sobol Convergence (`scripts/sensitivity_analysis.py`)

- Across 13 deterministic sensitivity scenarios (`baseline` plus 3 literature-motivated and 9 explicitly labeled hypothetical sensitivity assumptions) on `2026-11-30` ($n=446$ reachable, $172$ exposed), mean reachable HNDL shifts `1.80x` (`17.09` to `30.83`).
- Across 2,000 coherent Monte Carlo parameter draws, exposed-site Spearman $\rho$ has median `0.9288` (`p05–p95 [0.8637, 0.9501]`), exposed-site Kendall $\tau$-b median `0.8068` (`[0.7164, 0.8494]`), and sector Kendall $\tau$-b median `0.8222` (`[0.6444, 0.9556]`). Extreme sector ranks (`government` #1, `ecommerce` #9, `media` #10) remain robust, whereas mid-tier sectors (`education`, `telecom`, `payments`, `insurance`, `stock_broking`) vary across `4–6` rank positions.
- In `2026-11-30`, $n_B = 0$ so $e(B)$ has zero effect (negative finding); in `2026-10-26` ($n_B = 7$), removing Grade-B partial credit ($e(B)=1.0$ vs. $0.3$) increases Grade-B mean HNDL from `16.71` to `55.43` (`3.32x`).
- QMC `scipy.stats.sobol_indices` ($n=4,096$, max drift `<= 0.0056` from $n=2,048$) shows variance in `all_reachable_mean_hndl` is governed by $\alpha$ ($S_i=0.4962$, $S_{Ti}=0.5733$, 95% CI `[0.5471, 0.6037]`), hypothetical classical certificate authentication weight ($S_i=0.2343$, $S_{Ti}=0.2526$), shelf-life scale ($S_i=0.1138$, $S_{Ti}=0.1549$), and sector-weight contrast ($S_i=0.0738$, $S_{Ti}=0.1011$).

![Sensitivity and Sobol indices](../results/fig2_hndl_sensitivity_and_sobol.png)

---

## 4. Experiment C — Temporal Stability & Infrastructure Clustering (`scripts/temporal_analysis.py`)

- Across the 489-site closed cohort (`2026-10-22` to `2026-11-30`, $3,423$ observations): `431` (`88.14%`) were always reachable, `31` (`6.34%`) reachable once (`30` on `2026-10-22` only), `19` (`3.89%`) intermittent, and `8` (`1.64%`) never reachable.
- Default PQ trajectories: `242` (`49.49%`) persistent PQ, `172` (`35.17%`) never PQ, `39` (`7.98%`) reachable $\le 1$ scan, `28` (`5.73%`) monotonic `0->1` (`11/28` on `volt-adc`), `6` (`1.23%`) synchronized `1->0->1` oscillation behind `other` CDN, and `2` (`0.41%`) monotonic `1->0`. Of `69` reachable sites changing grade, `33` changed without a default KEX change (`17` cert validity, `10` probe support, `1` legacy TLS, `5` other).
- **Primary Clustering Specification (`5_cdn_plus_shared_srv_plus_singletons`, $k=225$):** $\text{ICC} = 0.8003$, $\text{DEFF} = 19.794$, $N_{\text{eff}} = 22.53$, and $t$-adjusted CR1 SE is `±8.29 pp` (`95% CI [45.55%, 78.22%]` vs. naive `±2.30 pp`). Grouping only by 5 CDNs + singletons ($k=244$) gives nearly identical results ($\text{ICC}=0.8421$, $\text{DEFF}=20.40$, $N_{\text{eff}}=21.87$, CR1 SE `±8.24 pp`), whereas lumping `223` unclassified origins into 1 stratum ($k=7$) artificially inflates $\text{DEFF}=70.50$. McFadden pseudo-$R^2$ for `http_cdn_status` alone is `0.3973` vs. `0.1614` for `sector` alone (combined `0.4391`).
- Excluding the single `volt-adc` vendor transition cluster (`11/28`) widens/attenuates paired significance ($p = 8.68 \times 10^{-7} \rightarrow 7.29 \times 10^{-4}$), and $k=225$ cluster bootstrapping widens the 95% CI on net gain (`+5.88 pp`) from `[3.62, 8.37]` to `[1.93, 12.22] pp`.

![Temporal trajectories and CDN clustering](../results/fig3_temporal_trajectories_and_clustering.png)

---

## 5. Experiment D — Coherent Multidimensional Comparison (`scripts/uncertainty_framework.py`)

Evaluating all 10 sectors simultaneously under **internally consistent global scenarios** $\theta^{(m)}$ (rather than combining incompatible per-site min/max extremes):
- Separates `2` PQ-default sites graded `F` solely for invalid certificates, `274/274` `A/A+` sites with `0.0%` PQC certificate signatures (`197` CDN-terminated), and `43` unreachable sites.
- Under coherent deterministic global parameter scenarios alone (reachable sites), **23 / 45 (51.11%)** sector pairs overlap and **11 / 45 (24.44%)** undergo direct within-scenario rank reversals; adding Manski missingness bounds yields **26 / 45 (57.78%)** joint coherent envelope overlap (e.g., `government` `[24.25, 76.32]`, `healthcare` `[23.58, 56.58]`, `banking` `[16.88, 42.19]`, `education` `[13.40, 35.64]`, `telecom` `[5.33, 32.00]`, `insurance` `[8.97, 27.46]`, `stock_broking` `[7.78, 22.17]`, `payments` `[7.47, 21.87]`, `ecommerce` `[0.90, 7.28]`, `media` `[0.32, 3.55]`). Across 2,000 coherent MC draws, **13 / 45** pairs reverse rank in $\ge 5\%$ of draws.

![Original vs 5D coherent uncertainty framework](../results/fig4_framework_uncertainty_comparison.png)
