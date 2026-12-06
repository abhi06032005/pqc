# Literature Review: Post-Quantum TLS Measurement, HNDL Risk Scoring, Missingness Bias, and Sensitivity Analysis

## 1. Scope and Search Strategy

This review surveys peer-reviewed and preprint literature across post-quantum Transport Layer Security (TLS) active measurements, Harvest Now, Decrypt Later (HNDL) risk assessment, active-scanning missingness and measurement bias, composite cryptographic risk-scoring methodologies, and uncertainty/sensitivity analysis. Sources were verified against NIST publications, IETF standards, ACM/IEEE/USENIX/Springer proceedings, peer-reviewed statistics/cybersecurity journals, and 2026 arXiv preprints.

---

## 2. Summary of Verified Literature

### 2.1 Post-Quantum Cryptography Standards and Transition Guidance

1. **National Institute of Standards and Technology (NIST) — FIPS 203, FIPS 204, and FIPS 205**
   - **Titles:** *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (FIPS 203); *Module-Lattice-Based Digital Signature Standard* (FIPS 204); *Stateless Hash-Based Digital Signature Standard* (FIPS 205)
   - **Author/Issuer:** National Institute of Standards and Technology (NIST)
   - **Publication Date:** August 13, 2024
   - **DOIs:** `https://doi.org/10.6028/NIST.FIPS.203`, `https://doi.org/10.6028/NIST.FIPS.204`, `https://doi.org/10.6028/NIST.FIPS.205`
   - **Contributions:** Standardized ML-KEM (derived from CRYSTALS-Kyber) for key establishment and ML-DSA / SLH-DSA (derived from CRYSTALS-Dilithium and SPHINCS+) for digital signatures, establishing the algorithmic targets for TLS key exchange and authentication migration.
   - **Limitations:** Algorithm specifications alone do not define network protocol deployment timelines, operational migration costs, or composite organizational risk weights.

2. **Moody, D., Perlner, R., Regenscheid, A., Robinson, A., & Cooper, D. (NIST IR 8547)**
   - **Title:** *Transition to Post-Quantum Cryptography Standards*
   - **Publication Date:** Initial Public Draft November 12, 2024; Final approved October 21, 2026 (published October 27, 2026)
   - **DOI / URL:** `https://doi.org/10.6028/NIST.IR.8547` | `https://csrc.nist.gov/pubs/ir/8547/final`
   - **Contributions:** Establishes deprecation timelines for quantum-vulnerable public-key algorithms (deprecation after 2030; disallowed after 2035) and outlines prioritization criteria emphasizing HNDL exposure for long-lived confidential data.
   - **Limitations:** Provides federal transition guidance rather than an empirical methodology for scoring external TLS endpoints under incomplete scan telemetry.

3. **Kwiatkowski, K., Kampanakis, P., Westerbaan, B. E., & Stebila, D. (IETF RFC 10024)**
   - **Title:** *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*
   - **Publication Date:** August 2026 (Standards Track; formerly `draft-ietf-tls-ecdhe-mlkem`)
   - **URL:** `https://www.rfc-editor.org/info/rfc10024`
   - **Contributions:** Standardizes `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024` hybrid key-exchange codepoints for TLS 1.3, directly matching the three hybrid groups probed by the upstream Q-Day India scanner.
   - **Limitations:** Covers TLS 1.3 key agreement only; does not address post-quantum authentication (certificates) or TLS 1.2 legacy stacks.

4. **Department of Science and Technology (DST) Task Force, Government of India**
   - **Title:** *Implementation of Quantum Safe Ecosystem in India* (under the National Quantum Mission; chaired by Dr. R. Upadhyay)
   - **Publication Date:** February 2026
   - **URL:** `https://dst.gov.in` (reported via DST/NQM policy summaries and DSCI/TEC subgroup outputs)
   - **Contributions:** Establishes India's national transition roadmap, recommending Critical Information Infrastructure (CII) migration milestones starting 2027 toward completion by 2029 and broader digital ecosystem adoption by 2033, alongside Cryptographic Bill of Materials (CBOM) practices.
   - **Limitations:** Policy roadmap timelines do not specify empirical telemetry protocols or statistical uncertainty quantification for national readiness tracking.

---

### 2.2 Post-Quantum TLS Measurement and Performance Studies

5. **Sikeridis, D., Kampanakis, P., & Devetsikiotis, M.**
   - **Title:** *Post-Quantum Authentication in TLS 1.3: A Performance Study*; and *Assessing the Overhead of Post-Quantum Cryptography in TLS 1.3 and SSH*
   - **Publication Date:** February 2020 (NDSS 2020); December 2020 (CoNEXT 2020)
   - **URL / DOI:** `https://www.ndss-symposium.org/ndss-paper/post-quantum-authentication-in-tls-1-3-a-performance-study/` | `https://doi.org/10.1145/3386367.3431305`
   - **Contributions:** Early experimental characterization of post-quantum key exchange and certificate-chain authentication overheads (handshake size, fragmentation, connection latency) in TLS 1.3.
   - **Limitations:** Controlled lab/testbed evaluations conducted prior to NIST FIPS 203–205 finalization and wide CDN hybrid rollout; does not analyze live internet measurement missingness.

6. **Sosnowski, M., Zirngibl, J., Sattler, P., & Carle, G.**
   - **Title:** *DissecTLS: A Scalable Active Scanner for TLS Server Configurations, Capabilities, and TLS Fingerprinting*
   - **Publication Date:** March 2023 (PAM 2023, Springer LNCS)
   - **DOI:** `https://doi.org/10.1007/978-3-031-28486-1_6`
   - **Contributions:** Demonstrates why multi-probe active TLS scanning is required to separate *negotiated defaults* from *supported server capabilities* and fingerprint TLS stacks at scale.
   - **Limitations:** Focuses on TLS capability enumeration rather than PQC risk scoring or longitudinal missingness bounds.

7. **Sosnowski, M., Wiedner, F., Hauser, E., Steger, L., Schoinianakis, D., Gallenmüller, S., & Carle, G.**
   - **Title:** *The Performance of Post-Quantum TLS 1.3*
   - **Publication Date:** December 2023 (ACM CoNEXT '23 Companion)
   - **DOI:** `https://doi.org/10.1145/3624354.3630585`
   - **Contributions:** Quantifies handshake latency and packet overhead of PQC and hybrid TLS 1.3 algorithms in realistic network conditions.
   - **Limitations:** Performance benchmarking study rather than longitudinal organizational readiness auditing.

8. **Delgado, J. L.**
   - **Title:** *Observability for Post-Quantum TLS Readiness: A Multi-Surface Evidence Framework*
   - **Publication Date:** May 4, 2026 (`arXiv:2605.02978`)
   - **URL:** `https://arxiv.org/abs/2605.02978`
   - **Contributions:** Explicitly argues that PQC TLS assessment must separate *endpoint capability*, *session negotiation*, *certificate-chain authentication*, *lifecycle*, and *provenance of missing observations*, rather than collapsing them into a single opaque scan indicator.
   - **Limitations:** Proposes an observability and schema architecture rather than an empirical statistical sensitivity audit of HNDL risk scores or longitudinal site-level instability.

9. **Dubey, V. M., & Varshney, G.**
   - **Title:** *Measurement Study of Post-Quantum Readiness of Internet: 2026*
   - **Publication Date:** June 15, 2026 (`arXiv:2606.16473`)
   - **URL:** `https://arxiv.org/abs/2606.16473`
   - **Contributions:** Evaluates 32,011 domains across sectors via negotiated TLS parameters, showing persistent reliance on TLS 1.2 (15.70% overall), including within critical sectors such as banking and government.
   - **Limitations:** Cross-sectional descriptive measurement; does not analyze composite HNDL scoring sensitivity or non-ignorable missingness bounds.

10. **Wickramasinghe, N., Li, F., Jha, S., & Shaghaghi, A.**
    - **Title:** *Mind the Gap: Policy vs Reality in Post-Quantum TLS Deployment*
    - **Publication Date:** July 31, 2026 (`arXiv:2607.29005`)
    - **URL:** `https://arxiv.org/abs/2607.29005`
    - **Contributions:** Conducts a longitudinal multi-vantage-point measurement (>2 billion TLS handshakes across 1 million domains from 11 vantage points), demonstrating rapid convergence on `X25519MLKEM768`, strong dependence on managed CDN/cloud providers, limited alignment with national policy timelines, and coexistence with legacy TLS configurations.
    - **Limitations:** Focuses on global top-ranked domains and protocol negotiation behavior rather than auditing HNDL composite risk-scoring formulas or missing-data bounds at a national target-cohort level.

11. **Loizou, K., & Ghadafi, E.**
    - **Title:** *Measuring Post-Quantum TLS Deployment Across UK Internet Sectors*
    - **Publication Date:** August 3, 2026 (`arXiv:2608.02147`)
    - **URL:** `https://arxiv.org/abs/2608.02147`
    - **Contributions:** Surveys 4,665 UK organizations across 10 sectors over HTTPS and SMTP STARTTLS, observing 44.0% HTTPS vs. 6.4% SMTP PQC key-exchange support, zero PQ certificate signatures, and showing statistically that infrastructure provider identity is far more predictive of PQC deployment than organizational sector. Cautions strongly against conflating external CDN-driven PQC visibility with full organizational migration readiness.
    - **Limitations:** Cross-sectional UK survey without longitudinal transition tracking, missingness bounding, or parametric HNDL risk-score sensitivity testing.

---

### 2.3 Harvest Now, Decrypt Later (HNDL) and Cryptographic Risk Scoring

12. **Mosca, M.**
    - **Title:** *Cybersecurity in an Era with Quantum Computers: Will We Be Ready?*
    - **Publication Date:** September–October 2018 (*IEEE Security & Privacy*, vol. 16, no. 5, pp. 38–41)
    - **DOI:** `https://doi.org/10.1109/MSP.2018.3761723`
    - **Contributions:** Formulates Mosca's Inequality ($X + Y > Z$), linking data confidentiality shelf-life ($X$), migration duration ($Y$), and time to a cryptographically relevant quantum computer ($Z$). Directly motivates shelf-life-weighted HNDL risk prioritization.
    - **Limitations:** Conceptual planning inequality; $X$, $Y$, and $Z$ are rarely empirically observable at the domain level during passive or active external scanning.

13. **Ma, C., Colon, L., Dera, J., Rashidi, B., & Garg, V.**
    - **Title:** *CARAF: Crypto Agility Risk Assessment Framework*
    - **Publication Date:** 2021 (*Journal of Cybersecurity*, vol. 7, no. 1, tyab013)
    - **DOI:** `https://doi.org/10.1093/cybsec/tyab013`
    - **Contributions:** Operationalizes Mosca's parameters into an organizational crypto-agility risk assessment lifecycle combining threat identification, asset inventory, timeline-risk estimation, and mitigation planning.
    - **Limitations:** Requires internal asset and remediation-effort metadata ($X, Y$); relies on qualitative or expert-assigned scales without formal global sensitivity testing of weight choices.

14. **Baseri, Y., Chouhan, V., Ghorbani, A., & Chow, A.**
    - **Title:** *Evaluation Framework for Quantum Security Risk Assessment: A Comprehensive Strategy for Quantum-Safe Transition*
    - **Publication Date:** 2025 (online 2024; *Computers & Security*, vol. 150, 104272; preprint `arXiv:2404.08231`)
    - **DOIs:** `https://doi.org/10.1016/j.cose.2024.104272` | `https://doi.org/10.48550/arXiv.2404.08231`
    - **Contributions:** Proposes a multi-layer quantum risk assessment framework covering algorithmic, certificate, and protocol planes across pre-, during-, and post-migration phases.
    - **Limitations:** Does not evaluate empirical active-measurement noise, unreachable-host encoding traps, or composite score rank instability across parameter perturbations.

15. **Spring, J. M., Hatleback, E. N., Householder, A. D., Manion, A., & Shick, D.**
    - **Title:** *Time to Change the CVSS?*
    - **Publication Date:** March–April 2021 (*IEEE Security & Privacy*, vol. 19, no. 2, pp. 74–78)
    - **DOI:** `https://doi.org/10.1109/MSEC.2020.3044475`
    - **Contributions:** Demonstrates how widely adopted cybersecurity scoring formulas combine heterogeneous technical attributes through unvalidated, opaque arithmetic weights, causing decision-makers to mistake technical severity indices for calibrated risk measurements.
    - **Limitations:** Critiques CVSS specifically rather than HNDL or post-quantum TLS readiness indices.

---

### 2.4 Missing Measurement Bias and Bounding in Active Scanning

16. **Durumeric, Z., Wustrow, E., & Halderman, J. A.**
    - **Title:** *ZMap: Fast Internet-Wide Scanning and Its Security Applications*
    - **Publication Date:** August 2013 (*22nd USENIX Security Symposium*)
    - **URL:** `https://www.usenix.org/conference/usenixsecurity13/technical-sessions/paper/durumeric`
    - **Contributions:** Establishes high-rate active internet measurement practices while noting packet-loss, timeout, and drop considerations in active probing.
    - **Limitations:** Stateless network-layer scanning; application-layer TLS handshakes exhibit substantially higher timeout and middlebox failure modes.

17. **Padmanabhan, R., Owen, P., Schulman, A., & Spring, N.**
    - **Title:** *Timeouts: Beware Surprisingly High Delay*
    - **Publication Date:** October 2015 (*ACM IMC '15*)
    - **DOI:** `https://doi.org/10.1145/2815675.2815704`
    - **Contributions:** Proves empirically that fixed probe timeout thresholds drop genuine heavy-tail responses from congested or distant networks, introducing non-random measurement truncation.
    - **Limitations:** Examines ICMP/round-trip delay distributions rather than multi-probe TLS handshakes or PQC ClientHello middlebox interference.

18. **Wan, G., Izhikevich, L., Adrian, D., Yoshioka, K., Holz, R., Rossow, C., & Durumeric, Z.**
    - **Title:** *On the Origin of Scanning: The Impact of Location on Internet-Wide Scans*
    - **Publication Date:** October 2020 (*ACM IMC '20*)
    - **DOI:** `https://doi.org/10.1145/3419394.3424214`
    - **Contributions:** Shows that single-vantage-point active scans systematically experience asymmetric blocking, reachability failures, and service-visibility artifacts relative to distributed vantage points.
    - **Limitations:** Evaluates classical port/banner reachability rather than post-quantum TLS hybrid ClientHello behavior.

19. **Little, R. J. A., & Rubin, D. B.**
    - **Title:** *Statistical Analysis with Missing Data* (3rd ed.)
    - **Publication Date:** 2019 (John Wiley & Sons)
    - **DOI:** `https://doi.org/10.1002/9781119482260`
    - **Contributions:** Formalizes MCAR, MAR, and MNAR missingness mechanisms, demonstrating when complete-case estimates are biased under non-random nonresponse (e.g., government or legacy endpoints timing out or failing TLS handshakes more often than CDN-backed hosts).
    - **Limitations:** General statistical theory requiring domain-specific identification assumptions or bounds.

20. **Manski, C. F.**
    - **Title:** *Nonparametric Bounds on Treatment Effects*
    - **Publication Date:** May 1990 (*The American Economic Review*, vol. 80, no. 2, pp. 319–323)
    - **URL:** `https://www.jstor.org/stable/2006567`
    - **Contributions:** Establishes worst-case/best-case identification bounds when outcomes are missing without imposing untestable missing-at-random assumptions—directly applicable to bounding PQC adoption and HNDL exposure under unreachable TLS scans.
    - **Limitations:** Worst-case bounds can be wide when missingness rates (e.g., 30% unreachable in the government sector) are substantial, motivating explicit reporting of interval widths alongside observed estimates.

---

### 2.5 Uncertainty and Sensitivity Analysis of Composite Indicators

21. **Saisana, M., Saltelli, A., & Tarantola, S.**
    - **Title:** *Uncertainty and sensitivity analysis techniques as tools for the quality assessment of composite indicators*
    - **Publication Date:** 2005 (*Journal of the Royal Statistical Society: Series A*, vol. 168, pp. 307–323)
    - **DOI:** `https://doi.org/10.1111/j.1467-985X.2005.00350.x`
    - **Contributions:** Introduces systematic rank-shift and variance-based auditing for composite indices built from subjective weights and normalization rules.
    - **Limitations:** Developed for socio-economic composite indicators; rarely applied in cybersecurity posture scorecards.

22. **Saltelli, A., Ratto, M., Andres, T., Campolongo, F., Cariboni, J., Gatelli, D., Saisana, M., & Tarantola, S.**
    - **Title:** *Global Sensitivity Analysis: The Primer*
    - **Publication Date:** 2008 (John Wiley & Sons)
    - **DOI:** `https://doi.org/10.1002/9780470725184`
    - **Contributions:** Defines variance-based Sobol indices and global parameter exploration methods to quantify how model assumptions drive output variance and ranking instability.
    - **Limitations:** Requires explicit specification of plausible input distributions/ranges.

23. **OECD & European Commission Joint Research Centre (Nardo, M., Saisana, M., Saltelli, A., Tarantola, S., Hoffmann, A., & Giovannini, E.)**
    - **Title:** *Handbook on Constructing Composite Indicators: Methodology and User Guide*
    - **Publication Date:** 2008 (OECD Publishing)
    - **DOI:** `https://doi.org/10.1787/9789264043466-en`
    - **Contributions:** Standardizes best practices against conflating multidimensional indicators into arbitrary weighted sums without publishing disaggregated sub-indicators and rank-sensitivity diagnostics.
    - **Limitations:** Methodological handbook rather than domain-specific cryptographic risk study.

---

## 3. Precise Research Gap and Refined Research Question

### What Recent 2026 Literature Already Establishes
Because several major studies appeared in mid-2026, it would be inaccurate to claim novelty merely for:
1. Measuring hybrid PQ-TLS adoption in the wild or observing convergence on `X25519MLKEM768` (`arXiv:2607.29005`, `arXiv:2606.16473`).
2. Demonstrating that infrastructure providers/CDNs explain more deployment variance than organizational sector, or that PQ certificates are absent (`arXiv:2608.02147`).
3. Proposing a multi-surface conceptual separation between capability, negotiation, certificates, and missingness (`arXiv:2605.02978`).

### Unaddressed Gap
None of the reviewed PQC TLS measurement studies (`arXiv:2605.02978`, `arXiv:2606.16473`, `arXiv:2607.29005`, `arXiv:2608.02147`) or quantum risk frameworks (`Ma et al. 2021`, `Baseri et al. 2025`) quantitatively audit how **composite HNDL risk scores and sector/site prioritizations** behave under:
1. **Non-ignorable active-scan missingness and encoding artifacts** (specifically evaluating Manski worst/best-case bounds alongside sentinel coding flaws such as assigning `hndlRisk = 0` to ungraded unreachable hosts).
2. **Global parametric sensitivity** of HNDL formulas (varying assumed confidentiality shelf life $X$, sector criticality weights, and partial hybrid exposure weights, and measuring Spearman $\rho$, Kendall $\tau$, variance attribution, and sector rank reversals).
3. **Longitudinal within-site volatility and CDN-clustered dependence** across repeated weekly scans of an Indian critical-infrastructure target cohort (3,918 observations across 570 websites and 8 snapshots, including a fixed 489-site panel across 7 snapshots).
4. **Operationalizing multidimensional separation directly against a live, public HNDL composite score** (`Q-Day India`) to compare single-number prioritization against decoupled uncertainty-aware dimensions without fabricating unmeasured ground-truth organizational sensitivity.

### Refined Research Question
*To what extent do sector-level conclusions, longitudinal PQC readiness trends, and HNDL risk prioritization rankings derived from public active TLS scans of Indian infrastructure remain invariant under (a) non-ignorable reachability missingness and sentinel-value coding, (b) alternative HNDL shelf-life, sector-weight, and exposure parameterizations, and (c) longitudinal site volatility and CDN/provider clustering?*
