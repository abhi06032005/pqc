# Research Contribution and Preprint Verdict (Post-Audit)

## 1. Positioning Relative to 2026 Literature

Recent 2026 studies already establish that global hybrid PQ-TLS deployment centers on `X25519MLKEM768` (`arXiv:2607.29005`), that TLS 1.2 persists in critical sectors (`arXiv:2606.16473`), that CDN/provider identity is substantially more predictive than organizational sector while PQC certificates remain at 0% (`arXiv:2608.02147`), and that readiness observability conceptually requires separating capability, negotiation, certificate chains, and missingness (`arXiv:2605.02978`). We credit those works directly and claim **no novelty** for observing CDN concentration, zero PQC certificates, or conceptual multi-surface separation.

## 2. Specific Contributions of This Audit

1. **Quantitative Missingness-Bound and Sentinel-Hazard Audit of a Public HNDL Index:** Applies Manski (1990) identification bounds and exact/repeated-measures inference (Monte Carlo exact contingency test, Cochran's $Q$, Fisher's exact test) to Q-Day India, showing how `30.5%` unreachable `government` hosts create `30.53 pp` adoption uncertainty (`[31.58%, 62.11%]`) and `-16.65`-point downward HNDL bias if raw JSON `hndlRisk=0` is averaged unmasked.
2. **Converged QMC Sobol & Coherent Scenario Rank-Stability Analysis:** Demonstrates that while extreme sector priorities (`government` #1; `ecommerce`/`media` #9–#10) remain robust, unmeasured structural choices ($\alpha$ trade-off $S_{Ti}=0.573$, classical cert auth $S_{Ti}=0.253$) cause `24.44%` within-scenario rank reversals across deterministic scenarios and `57.78%` (`26/45`) overlapping joint sector envelopes under internally consistent global parameterizations.
3. **Cluster-Aware Longitudinal Deconstruction:** Quantifies provider clustering (`k=225` primary `ICC=0.8003`, `DEFF=19.79`, `N_eff=22.53`, McFadden $R^2_{\text{CDN}}=0.397$ vs. $R^2_{\text{sector}}=0.161$) and documents that `11/28` longitudinal `0->1` upgrades occurred on one server banner (`volt-adc`), `6/6` intermittent sites oscillated identically behind `other` CDN, and `33/69` grade changes occurred without default KEX changes.
4. **Empirical Pseudonymization & Reproducibility Remediation:** Audits real leak channels in flattened scan telemetry (`error_detail`, `cert_validation_error`, custom `http_server`), enforces dataset pinning (`dataset_pin.json`), and implements independent raw-JSON recomputation verification.

## 3. Critical Verdict for Public Preprint Submission

- **Verdict:** **CONDITIONAL GO** as a tightly scoped methodological audit preprint (*"Uncertainty in Post-Quantum Readiness Assessment: A Longitudinal Audit of India's Public TLS Infrastructure"*). **NO-GO** for claiming national Indian internet prevalence, causal scanner-location effects, or validated predictive accuracy of HNDL risk scores.
- **See [`reports/final_scientific_audit.md`](final_scientific_audit.md)** for full reviewer rejection risks and privacy governance requirements.
