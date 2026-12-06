# Final Scientific, Statistical, and Privacy Audit

## 1. Executive Summary

This audit evaluates the complete pipeline, statistical methodology, bibliographic integrity, and privacy governance of the repository (`https://github.com/abhi06032005/pqc`) prior to manuscript preparation. Following independent raw-JSON recomputation, statistical test replacement, coherent scenario recalculation, and live online verification of all 25 bibliographic records, the corrected evidence supports a **narrowly scoped methodological audit preprint** (*"Uncertainty in Post-Quantum Readiness Assessment: A Longitudinal Audit of India's Public TLS Infrastructure"*), subject to explicit limitations regarding non-probability sampling, short observation duration, and absence of ground-truth retention/compromise validation.

---

## 2. Independent Raw-JSON Recomputation Audit

Running [`scripts/verify_raw_recomputation.py`](../scripts/verify_raw_recomputation.py) directly over all eight preserved snapshots in `data/raw/` (bypassing `master_dataset.csv`) confirmed 100% numerical reconciliation:
- **Observations:** `3,918` across `8` dated snapshots (`2026-10-21` to `2026-11-30`), `570` unique hostnames (`495` in Snapshot 1; `489` fixed closed cohort across Snapshots 2–8).
- **Reachability:** `3,607` reachable (`92.062%`), `311` unreachable (`7.938%`).
- **Scoring fidelity:** `0` grade mismatches and `0` HNDL mismatches against upstream Go `Grade()` and `HNDLRisk()` across every row of every raw JSON snapshot.
- **Provenance pinning:** All 9 preserved raw files (`8` dated snapshots + `latest.json`) match `data/dataset_pin.json`, `source_manifest.csv`, and upstream `git show <commit>:<path>` SHA-256 checksums (`pin_verified=True`, `upstream_git_verified=True`).

---

## 3. Statistical Validity and Methodological Findings

1. **Missingness Mechanisms and Statistical Tests:**
   - Across sectors in `2026-11-30`, `7 / 20` contingency cells have expected counts $< 5$ ($\min E = 1.32$). Replacing asymptotic $\chi^2$ with a 100,000-resample Monte Carlo exact test yields $p = 1.00 \times 10^{-5}$. Across the 7-snapshot closed panel ($n=489$), repeated-measures Cochran's $Q = 105.225$ ($\text{df}=6$, $p = 2.03 \times 10^{-20}$) establishes significant reachability variation over time.
   - Between `2026-10-22` and `2026-10-26`, `38` sites became unreachable vs. `3` becoming reachable (exact McNemar $p = 1.05 \times 10^{-8}$), with `15.56%` attrition among previously classical endpoints vs. `1.20%` among previously PQ-default endpoints (Fisher's exact $\text{OR} = 0.0657$, $p = 1.75 \times 10^{-9}$).
   - **Critical epistemic boundary:** Rejecting MCAR demonstrates that missingness depends on observed sector and baseline TLS posture, which is consistent with **either MAR or MNAR**; observed telemetry alone cannot distinguish MAR from MNAR (Little & Rubin, 2019). Manski (1990) worst/best-case bounds (`[56.44%, 65.24%]` overall on `2026-11-30`; `[31.58%, 62.11%]` for `government`) are valid without assuming either.
   - **Causal restraint:** Execution timestamps (`+05:30` vs. `Z`), OS socket strings (`wsarecv` vs. `connection reset`), and runner IPs (`10.138.29.94` vs. `10.1.0.*`) indicate an execution-environment shift between `2026-10-22` and `2026-10-26` while `scan.go` stayed identical (`46a851bf`), but observational data cannot isolate scanner location from concurrent network or target-side firewall changes.

2. **Infrastructure Clustering and Small-Cluster Caution:**
   - Treating the `223` unclassified origins (`unknown_no_header_match`) as a single cluster (`k=7`, `DEFF=70.50`, `N_eff=6.33`) artificially inflated design effects. Under the corrected primary specification (`5` detected CDNs + `3` shared server banners + `217` singleton origins, `k=225`), `ICC = 0.8003`, `DEFF = 19.794`, `N_eff = 22.53`, and CR1 standard error is `±8.29 pp` (vs. `±2.30 pp` naive unclustered SE). Even with `k=225`, five large CDN clusters (`n=6` to `60`) induce substantial cluster-size skewness, so cluster-robust CIs remain approximate.
   - Logistic McFadden pseudo-$R^2$ (`0.3973` for `http_cdn_status` alone vs. `0.1614` for `sector` alone) confirms that public edge classification explains more than twice the deviance of organizational sector in this cohort, consistent with Loizou & Ghadafi (2026).

3. **Sobol Convergence and Coherent Scenario Overlap:**
   - QMC `scipy.stats.sobol_indices` ($n=4,096$) converged with maximum drift `0.0056` ($S_i$) and `0.0019` ($S_{Ti}$) between $n=2,048$ and $n=4,096$. Unmeasured model choices ($\alpha$ trade-off $S_{Ti}=0.573$, classical certificate auth weight $S_{Ti}=0.253$, shelf-life scale $S_{Ti}=0.155$) dominate variance in reachable mean HNDL.
   - Recalculating sector separability strictly under **coherent global parameter scenarios** $\theta^{(m)}$ removes the incompatible-extrema bias (`71.1%` -> **`57.78%` [26/45]** joint coherent scenario + missingness overlap; **`51.11%` [23/45]** parameter-only overlap; **`24.44%` [11/45]** direct within-scenario deterministic rank reversals). Notably, extreme ranks (`government` #1; `ecommerce`/`media` #9–#10) remain robust, demonstrating bounded rather than total rank collapse.

4. **Cryptographic Threat Separation and Fair Upstream Attribution:**
   - Public-facing hybrid key exchange (`X25519MLKEM768`) protects confidentiality against passive HNDL traffic harvesting today, whereas certificate signatures (`0 / 3,607` PQC) govern future quantum authentication/impersonation integrity once a CRQC exists and remain classically valid today (`>=2048`-bit RSA or ECDSA).
   - The upstream Q-Day India web frontend (`IndexTable.tsx`, `SiteReport.tsx`, `report.ts`) properly hides `RiskMeter` and excludes `grade === null` rows from headline denominators; only downstream analysts reading raw/CSV exports without filtering on `reachable` risk misinterpreting the non-nullable `hndlRisk=0` JSON encoding.

---

## 4. Privacy and Repository Governance Assessment

- **Current Repository State:** Both `data/raw/*.json` (verbatim CC BY 4.0 upstream snapshots containing `host` and `org`) and sanitized `data/processed/master_dataset.csv` (which removes raw hostnames, IPs, and custom org banners, leaving `0` direct leaks, but retains unsalted `website_id` hashes and `91.82%` unique quasi-identifiers) currently reside in `https://github.com/abhi06032005/pqc` from prior commits (`08815e6`, `57e60dc`).
- **Policy Compliance:** Per audit constraints, Git history was **not** rewritten and previously pushed files were **not** deleted without explicit user approval.
- **Recommended Preprint Archival Standard:** Before linking a public archival companion repository in an academic submission (e.g., Zenodo/GitHub release), with user approval we recommend removing `data/raw/*.json` and site-level `master_dataset.csv` from public archival redistribution (adding them to `.gitignore`) while keeping `data/dataset_pin.json`, `data/pinned_scan.schema.json`, `scripts/download_data.py`, all aggregate `results/`, `reports/`, `tests/`, and `paper/`. This allows full bit-exact reproduction directly from the upstream `Q-Day-India` Git history without mirroring per-institution vulnerability rosters in the preprint artifact.

---

## 5. Critical Reviewer Verdict (Rejection Risks & Suitability)

### Why a Critical Reviewer Might Reject This Paper
1. **Small convenience sample and short 39-day window:** `489` stable websites across 10 unbalanced sectors (`15`–`95` per sector) over 7 weekly scans cannot represent India's broader national infrastructure or long-term migration velocity.
2. **Public edge visibility only:** `71.9%` of `A`/`A+` endpoints sit behind third-party CDNs; back-end origin TLS, email (`SMTP`), APIs, and internal networks are unobserved.
3. **Lack of external criterion ground truth:** Without real organizational data-retention schedules or incident outcomes, sensitivity analysis can audit *internal score instability* (`57.8%` overlapping envelopes, `24.4%` rank reversals) but cannot prove whether any alternative weighting is empirically *more accurate*.
4. **Partial robustness at the extremes:** Top (`government`) and bottom (`ecommerce`, `media`) sector priorities remain stable across perturbations, so reviewers expecting dramatic rank reversal everywhere may find the sensitivity effect moderate unless middle-tier prioritization and missingness distortions are clearly framed.

### Actual Defensible Contribution & Suitability Verdict
- **Actual Contribution:** A reproducible, end-to-end empirical **uncertainty and sensitivity audit** of an operational public composite HNDL scoring framework—demonstrating how differential reachability missingness (`30.5%` in `government`), execution-shift attrition (`p = 1.75e-9`), CDN/vendor clustering (`ICC = 0.800`, `DEFF = 19.8`, `11/28` transitions on `volt-adc`), and uncalibrated formula weights (`alpha`, classical certificate penalty) alter composite HNDL magnitudes, inflate naive `p`-values, and render `57.8%` of pairwise sector priority comparisons indistinguishable.
- **Suitability for Public Preprint Submission:** **SUITABLE (Conditional GO)** as a tightly scoped *measurement-audit and statistical-methodology preprint* (e.g., arXiv `cs.CR`) provided the manuscript avoids national prevalence claims, avoids causal scanner-location claims, uses exact/cluster-aware inference, and links only an aggregate-only public companion artifact.
