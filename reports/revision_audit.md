# Revision Audit

## Scope

This revision turns the manuscript into a reproducible secondary audit of the pinned Q-Day India dataset. It does not alter raw data, run live scans, claim peer review, or present a new risk model.

## Changes made

- Rewrote the abstract and paper in shorter academic English. Removed student and restaurant analogies, extended formula exposition, and repeated claims.
- Set the references in a full-width, ragged-right LaTeX bibliography so entry labels and URL breaks align consistently.
- Replaced Sobol variance decomposition and random parameter draws with 13 explicit deterministic scenarios: one upstream baseline, three literature-informed choices, and nine hypothetical stress tests. Both scenario analyses now use the same definitions and count.
- Marked the long-retention sector values as analyst-selected examples. Literature motivates considering long-lived data but does not prescribe these sector values.
- Added a single results table for all ten sectors showing the latest observed adoption rate and worst-case/best-case bounds.
- Reframed the 16.65-point government difference as a missing-data and schema-interpretation warning. The upstream dashboard excludes ungraded records.
- Corrected endpoint counts: 446 is the number of reachable endpoints, not the number hosted by CDNs. The header heuristic labels 207 endpoints; 239 remain unclassified. Of 276 PQ-default endpoints, 198 have one of the five provider labels.
- Replaced the fixed effective-sample-size claim with a conditional variance-inflation comparison. The estimated design effect and cluster-robust standard error are labeled as approximate and sensitive to grouping choices.
- Described the 11 of 28 shared-proxy transitions as consistent with a common infrastructure rollout, without assigning cause or an organization-level decision.
- Added related work on Schaumann's public scans, F5 Labs, the Australian PQC Observatory, NIST, RFC 10024, and recent PQ-TLS measurements. Preprints, industry research, and practitioner posts are identified as such.
- Added a 15-question interview guide and updated the README, audit reports, results scripts, and figures.
- Preserved source attribution, snapshot checksums, the fixed seed used by bootstrap analyses, automated tests, privacy protections, and an AI-assistance disclosure.

## Numerical checks

- The raw snapshots contain 3,918 records, 570 pseudonymous websites, and eight dated collections.
- Independent grade and score recomputation matched all 3,918 rows.
- In the October 22 to October 26 transition, 35/225 previously classical sites and 3/251 previously PQ-default sites became unreachable. The exact test result is Fisher's p = 1.75 × 10⁻⁹.
- The latest snapshot has 446 reachable sites, 276 default PQ observations, and 43 missing outcomes among 489 sites. Worst-case/best-case adoption is 56.44% to 65.24%.
- The 13-scenario comparison found a mean HNDL range of 17.09 to 30.83. The three literature-informed choices had Kendall rank agreement of at least 0.9556 and maximum sector movement of one rank; the hypothetical stress tests reached three ranks of movement.
- The government naive-zero difference is 54.55 minus 37.89 = 16.65 points.

## Validation record

Validation completed on Python 3.13.7. Pinned-data validation, preprocessing, independent raw-score recomputation, missingness analysis, the shared 13-scenario sensitivity analysis, temporal analysis, uncertainty framework, and four-figure generation all completed successfully. The revised automated suite passed all 10 tests (`python -m pytest -v`).

Tectonic compiled `main.tex` successfully after fetching its TeX bundle. The resulting eight-page PDF was rendered to images and every page was visually inspected. The build emitted underfull box spacing warnings, but no compilation errors or visible clipping. The reviewed build is saved as `paper/preprint.pdf`. The temporal summary and console output no longer report an effective sample size; the heuristic design effect and cluster-robust standard error remain explicitly conditional on the grouping.

## Unresolved limitations

- The target list is curated and is not a probability sample of Indian websites.
- The observation window is short, and scanner implementation and execution conditions changed.
- Header-based provider labels do not identify site ownership or prove that a provider caused a transition.
- Cluster-robust uncertainty depends on heuristic cluster assignment and a few large groups.
- The scenario values are not calibrated from organizational retention data; the scenario envelope is not a confidence interval.
- Website identifiers remain pseudonymous hashes of a public roster.
- The Schaumann source is a personal blog. Its page could not be opened by the research browser; the title and date were confirmed through an RSS listing and citation in a measurement paper. The paper treats it as context only.
