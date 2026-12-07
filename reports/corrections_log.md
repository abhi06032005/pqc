# Revision Corrections Log

| Topic | Earlier issue | Current treatment |
|---|---|---|
| Scenario analysis | Sobol indices and random parameter draws introduced ranges and variance claims that were difficult to defend. | Removed them. Sensitivity and bounds scripts now share 13 deterministic scenarios with explicit categories and values. |
| Scenario labels | Literature-motivated values could be read as prescribed by the literature. | The longer-retention sector values are labeled as analyst-selected illustrations; nine other alternatives are labeled hypothetical stress tests. |
| Scenario count | Sensitivity and framework used 13 and 10 scenarios. | Both now use the same 13 scenarios. |
| Scan failures | Missing scans could be confused with safe endpoints. | Report explicit unknown counts and worst-case/best-case adoption bounds. |
| Zero placeholders | The 16.65-point result could be read as an upstream dashboard defect. | Reframed it as a warning for downstream averaging; the dashboard excludes ungraded records. |
| Endpoint count | 446 was described as CDN-hosted. | 446 is total reachable endpoints; 207 have one of five provider labels and 239 are unclassified. |
| Cluster estimate | Effective sample size was stated too confidently. | Report conditional variance inflation and an approximate cluster-robust standard error. |
| Infrastructure changes | Shared proxy pattern could be called a coordinated rollout as fact. | Describe 11/28 shared-banner transitions as consistent with a common rollout, without causal attribution. |
| Literature | Related-work section over-relied on unqualified claims and missed newer observatories and industry measurement. | Rewrote it with source types and peer-review status made clear. |
| Writing | Long math, analogies, and repeated claims obscured findings. | Rewrote in plain academic English and kept only the directly relevant test and simple percentage bounds. |
| Reproducibility | README, paper, outputs, and tests described different analyses. | Reconciled result outputs, figures, scripts, tests, documentation, and PDF. |
