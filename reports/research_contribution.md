# Research Contribution and Preprint GO/NO-GO Assessment

## 1. Situating Contribution Relative to 2026 Literature

Recent 2026 preprints establish several foundational empirical facts about post-quantum TLS deployment:
- **Wickramasinghe et al. (`arXiv:2607.29005`, July 2026)** and **Dubey & Varshney (`arXiv:2606.16473`, June 2026)** document global convergence on `X25519MLKEM768`, continued TLS 1.2 reliance, and managed-provider dominance.
- **Loizou & Ghadafi (`arXiv:2608.02147`, August 2026)** demonstrate across 4,665 UK organizations that infrastructure provider identity explains substantially more PQC variance than organizational sector and that PQ certificates remain absent.
- **Delgado (`arXiv:2605.02978`, May 2026)** introduces a conceptual multi-surface observability schema separating capability, negotiation, certificates, lifecycle, and missing-observation provenance.

Accordingly, this study **does not claim novelty** for discovering that PQC certificates are absent, that CDNs drive much of public hybrid KEX adoption, or that measurement surfaces should be separated conceptually.

---

## 2. Distinct Contributions Beyond Existing Work

1. **First Quantitative Audit of Composite HNDL Risk Scoring Under Non-Ignorable Missingness and Parametric Uncertainty:**
   - Applies Manski (1990) worst/best-case nonparametric bounds and Saltelli-Sobol global sensitivity analysis (Saisana et al. 2005; Saltelli et al. 2008) to an operational, public PQC readiness index (`Q-Day India`).
   - Proves empirically how an upstream sentinel convention (`hndlRisk = 0` for ungraded unreachable hosts) masks a `-16.65`-point downward bias and `+30.53 pp` zero-risk inflation in high-unreachability critical infrastructure (`government`, 30.5% unreachable).
2. **Empirical Demonstration of Vantage-Point MNAR Attrition in Longitudinal PQC Scans:**
   - Documents how an unannounced scanner execution shift (from local IST Windows execution to GitHub Actions UTC Linux runners, alongside a `scan.go` change under unchanged `scannerVersion = 1.0.0`) caused `15.56%` attrition among classical-TLS sites vs. `1.20%` among PQ-default sites ($p = 2.12 \times 10^{-8}$), generating a `+5.32 pp` illusory jump inside overlapping Manski bounds.
3. **Quantification of Cluster-Inflated Statistical Inference in Regional Longitudinal PQC Telemetry:**
   - Replicates provider dominance in an Indian target cohort ($R^2_{\text{CDN}} = 0.435$ vs. $R^2_{\text{sector}} = 0.198$; $\text{ICC} = 0.516$, $\text{DEFF} = 70.5$, $N_{\text{eff}} = 6.33$) and further demonstrates that **temporal adoption transitions themselves are vendor-clustered** (`11/28` upward transitions on a single `volt-adc` edge platform; `6/6` intermittent oscillations synchronized on `other` CDN).
4. **Operationalizing Five-Dimension Uncertainty-Aware Reporting Against a Live HNDL Index:**
   - Shows quantitatively that propagating both missingness and plausible parameter ranges renders **32 / 45 (71.1%)** pairwise sector HNDL priority comparisons overlapping—exposing false precision in strict single-score sector rankings without claiming unverified predictive superiority.
5. **Audit of Practical Pseudonymization Leaks in Public Scan Derivatives:**
   - Identifies concrete re-identification channels in flattened scan datasets (raw hostnames/IPs in `error_detail` and `cert_validation_error`, custom org `Server` banners, 91.8% quasi-identifier uniqueness, and unsalted roster-reversible hashes) and provides verified sanitization rules.

---

## 3. Evidence-Based GO / NO-GO Recommendation for Writing a Preprint

### Recommendation: **CONDITIONAL GO** (Methodological Audit & Uncertainty Analysis Paper) / **NO-GO** (National Prevalence or Validated Risk-Prediction Paper)

| Framing Option | Verdict | Evidence Basis |
|---|---|---|
| **Methodological Audit & Sensitivity Paper:** *"Uncertainty-Aware Post-Quantum Risk Scoring: A Sensitivity Analysis of India's Digital Infrastructure"* (explicitly scoped to the Q-Day India target cohort and composite score diagnostics) | **GO** | Strong, reproducible empirical mechanisms: $p=6.35 \times 10^{-14}$ sectoral MNAR, $p=2.12 \times 10^{-8}$ vantage-shift attrition artifact, $\text{ICC}=0.516$ / $\text{DEFF}=70.5$ clustering, $R^2_{\text{CDN}} > 2\times R^2_{\text{sector}}$, `volt-adc` transition clustering, Sobol variance attribution, and 71.1% overlapping joint uncertainty intervals across sectors. |
| **National-Level PQC Readiness Prevalence Paper:** Claiming representative adoption or causal timelines across all Indian banks/hospitals/government portals | **NO-GO** | Convenience/non-probability target roster ($n=489$ stable sites), uneven sector sizes ($15$ to $95$), short 39-day window, and single-endpoint public edge visibility (`71.9%` of `A/A+` sites terminate at detected CDNs). |
| **Validated Organizational Risk Predictor:** Claiming the 5D framework predicts real breach probability or actual organizational HNDL exposure more accurately | **NO-GO** | Zero ground-truth data on organizational data retention lifetimes ($X$), internal/origin cryptography, or compromise outcomes; 100% of `shelfLifeYears` values are hardcoded sector defaults. |

### Concrete Pre-Submission Conditions for the Preprint
1. Frame the paper explicitly as a **measurement-methodology, missingness, and composite-score sensitivity audit** of public PQC readiness telemetry, referencing India's Q-Day India dataset as an empirical case study rather than a probability sample of India's entire internet.
2. Highlight negative and stabilizing findings candidly (e.g., extreme sector ranks #1 `government` and #9–#10 `ecommerce`/`media` remain fairly robust across parameter perturbations; Grade-B exposure $e(B)$ has zero effect on `2026-11-30` because $n_B = 0$; deterministic shelf-life scaling alone preserves rank correlation among zero-tied sites).
3. Cite `arXiv:2605.02978`, `arXiv:2606.16473`, `arXiv:2607.29005`, and `arXiv:2608.02147` accurately to position the contribution strictly on **composite HNDL scoring uncertainty, Manski missingness bounds, and vendor-clustered longitudinal dynamics**.
4. Keep all published artifacts strictly aggregated without institution-specific weakness rankings.
