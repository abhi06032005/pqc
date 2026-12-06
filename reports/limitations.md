# Methodological Limitations and Scope Boundaries

1. **Non-Probability Target Roster & No National Generalization:**
   - The underlying dataset tracks a curated roster (495 sites in Snapshot 1; 489 verified sites in Snapshots 2–8, 570 unique hostnames total) across 10 unbalanced sectors ($n=15$ in `telecom` to $n=95$ in `government`). Because sites were not probability-sampled from India's complete domain space, all estimates apply strictly to the observed Q-Day India target cohort and cannot be generalized as national-level prevalence across all Indian institutions.

2. **Public TLS Edge Visibility Only (No Origin or Internal Cryptography):**
   - Active probes connect solely to `host:443` and inspect one public TLS endpoint per hostname. Among `2026-11-30` `A`/`A+` sites, `71.90%` (197/274) terminate at a detected CDN edge (`cloudflare`, `cloudfront`, `akamai`, `fastly`, `other`), and `223` reachable sites lack recognized CDN response headers (which may still sit behind unlabeled proxies or WAFs). Back-end origin links, internal networks, databases, VPNs, email (`SMTP`), and codebases are unobserved.

3. **Short Observation Window and Unversioned Scanner / Vantage Changes:**
   - The stable panel spans **39 days** (7 weekly scans from `2026-10-22` to `2026-11-30`). Between `2026-10-21` and `2026-10-22`, both the target roster (81 dropped / 75 added) and `scanner/internal/scan/scan.go` changed while `scannerVersion` remained `"1.0.0"`. Between `2026-10-22` and `2026-10-26`, execution shifted from a local IST Windows host to Linux GitHub Actions runners, inducing differential timeout attrition (`15.56%` among classical sites vs. `1.20%` among PQ sites).

4. **Absence of Empirical Ground Truth for Data Sensitivity and Retention ($X, w_s$):**
   - Every observation's `shelf_life_years` is identical to its hardcoded sector default (`1` to `25` years), and `sectorWeights` are heuristic constants (`0.2` to `1.0`). No empirical organizational retention schedules, data classification inventories, or breach/compromise outcomes exist in the dataset. Consequently, neither the upstream score nor the 5D uncertainty envelope can claim criterion-validated predictive accuracy.

5. **Small Number of Infrastructure Clusters & Heuristic CDN Labeling:**
   - `http_cdn_status` derives from HTTP `HEAD /` response headers rather than authoritative BGP/ASN ownership records; `16` reachable sites in `2026-11-30` failed the `HEAD` probe (`unknown_head_failed`), leaving their edge provider unobserved. Moreover, when `ICC = 0.516` across only 7 `http_cdn_status` groups, cluster-robust standard errors and cluster bootstraps have few degrees of freedom ($k=7$), so cluster-adjusted variance estimates are themselves approximate.

6. **Residual Quasi-Identifier Risk Despite Direct-Leak Sanitization:**
   - Although `scripts/preprocess.py` removes all direct hostnames, IPv4/IPv6 addresses, and organization-specific `http_server` banners from `master_dataset.csv`, `website_id` remains an unsalted SHA-256 digest of the hostname (100% invertible by anyone holding the public `Q-Day-India` roster), and certificate issuer/expiry/subsector combinations uniquely identify `91.8%` of sites in a single snapshot. All published outputs therefore remain strictly aggregated.

7. **Classical Cryptography Not Claimed Broken Today:**
   - Classical RSA (`>=2048`-bit) and ECDSA/X25519 remain secure against known classical attacks today; HNDL exposure reflects future cryptanalytically relevant quantum risk (CRQC) rather than an active breach or classical cryptanalytic break.
