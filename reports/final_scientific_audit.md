# Scientific Audit

## Assessment

The evidence supports a tightly scoped measurement audit of one public dataset. The strongest conclusions are differential missingness by prior observed posture, provider-associated concentration in endpoint observations, and sensitivity of composite scores to selected assumptions.

## Verified findings

- Direct raw-JSON recomputation (using shared scoring functions) matches the source grades and HNDL scores for all 3,918 raw records.
- In one transition, previously classical endpoints had a 15.6% failure rate versus 1.2% for PQ-default endpoints (Fisher's exact p = 1.75 × 10⁻⁹). The unadjusted test assumes independent endpoints and is exploratory because infrastructure is shared; the difference is not causal evidence.
- The latest cohort has 43 missing outcomes. Worst-case/best-case PQ adoption is 56.44% to 65.24%.
- The 446 latest reachable endpoints include 207 with one of five provider labels and 239 unclassified endpoints. They are not all CDN-hosted.
- Eleven of 28 persistent PQ switches shared a proxy banner. This supports cautious language about a common infrastructure pattern, not attribution of a coordinated decision.
- A single set of 13 documented scenarios is used in both score and bounds analyses. Literature-informed comparisons retain broad sector order; stress tests can move middle sectors further.
- The primary heuristic cluster model gives a design effect of 19.8. It is a variance diagnostic, not a definitive effective sample size.

## Review risks addressed

The revision removes Sobol analysis and random parameter draws, labels illustrative and hypothetical parameters, corrects endpoint classification, clarifies missing-value zeros, tones down causal and organizational claims, and adds limitations and reproducibility disclosures. The 16.65-point difference is identified as a downstream missing-data warning; the upstream dashboard filters ungraded rows.

## Remaining risks

The roster is non-probability, the study is short, ownership is unknown, provider labels are heuristic, and score lifetimes are assumptions. No organization-level ground truth or breach outcome is available. The paper should not be presented as peer reviewed or as a national readiness estimate.
