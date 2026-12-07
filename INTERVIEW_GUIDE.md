# Research Interview Guide

These answers are short starting points. Be ready to explain the data and limits in your own words.

## 1. What question did this project address?

I checked whether a public post-quantum TLS readiness dashboard gives stable conclusions when scans fail, websites share infrastructure, or score assumptions change. I analyzed the existing Q-Day India dataset and did not run new website scans.

## 2. What is the project's contribution?

It is a reproducible secondary audit of one public scoring pipeline. It independently recomputes the source scores and tests how missing scans, provider labels, and explicit alternative scoring choices affect the reported measurements. It does not claim a new PQC protocol or a new risk model.

## 3. Why does PQC readiness matter before a large quantum computer exists?

An attacker could record encrypted traffic now and try to decrypt it later. Hybrid post-quantum key exchange can protect the confidentiality of new TLS sessions against that future threat, if the normal default connection negotiates it.

## 4. How do key exchange and certificates differ?

Key exchange establishes the session secret and protects confidentiality. Certificates authenticate the server. A future quantum computer could threaten both classical mechanisms, but a classical certificate does not let someone decrypt a recorded session. They are separate measurements.

## 5. What did the dataset contain?

It contained 3,918 scan records for 570 pseudonymous websites over eight snapshots spanning 39 days. The last seven snapshots followed the same 489-site panel. The source files and checksums are pinned in the repository.

## 6. What counted as post-quantum adoption?

I counted a site as PQ-enabled only when the scan observed a hybrid key-exchange group in the default TLS handshake. Support detected only in a special probe was kept distinct because ordinary clients may not negotiate it.

## 7. What was the strongest missing-scan result?

Between October 22 and October 26, 35 of 225 previously classical endpoints became unreachable, compared with 3 of 251 endpoints that previously used PQ-default key exchange. That is 15.6% versus 1.2%, with Fisher's exact p = 1.75 × 10⁻⁹.

## 8. What does that p-value tell you?

Under the test's null model of no association between prior posture and attrition, a difference at least this large would be very unlikely. It does not show that key-exchange posture caused the failures. The scanner and execution environment also changed during this period.

## 9. How did you handle missing adoption outcomes?

I showed worst-case and best-case bounds. The lower bound treats every missing site as classical; the upper bound treats every missing site as PQ-enabled. For the final snapshot, adoption is between 56.4% and 65.2% under those assumptions.

## 10. What is the 16.65-point government result?

The raw JSON stores a zero in the score field when a scan is unreachable. If an analyst averages those values without filtering missing scans, the government mean falls from 54.55 to 37.89. The upstream dashboard filters ungraded records, so this is a warning for secondary analyses rather than a dashboard defect.

## 11. What evidence suggests a shared infrastructure rollout?

Of 28 websites that changed from classical to PQ-default and stayed there in the stable panel, 11 shared a volt-adc proxy banner. This pattern is consistent with a common infrastructure change. It does not prove the banner's owner or identify which organization made a decision.

## 12. Were all 446 reachable endpoints CDN-hosted?

No. There were 446 reachable endpoints total. Header heuristics assigned one of five provider labels to 207; 239 were unclassified. Of 276 PQ-default endpoints, 198 had a provider label. A provider label is evidence about the public edge, not the full organization.

## 13. Why discuss clustering if you cannot identify every organization?

Many websites can share a CDN or proxy, so their observed settings may move together. Under one documented grouping, the estimated variance inflation was about 19.8 and the cluster-robust standard error was 8.29 percentage points. These estimates depend on heuristic labels and are approximate; I do not convert them into a definite independent sample size.

## 14. What did the scenario analysis show?

I compared 13 fixed choices: one source baseline, three literature-informed measurement choices, and nine hypothetical stress tests. The literature-informed choices kept broad sector order stable, with Kendall agreement of at least 0.956 and no movement above one rank. Stress tests moved some middle sectors by up to three ranks. The results depend on the chosen values.

## 15. What are the main limitations, and how can someone reproduce the work?

The target list is curated, the study lasts only 39 days, and scans observe public endpoints rather than entire organizations. The data do not include retention schedules or security outcomes, so the HNDL score is not a calibrated breach probability. Reproduction uses the pinned snapshots, checksums, scripts, fixed bootstrap seed, and automated tests; no live probes were run. AI assistance was disclosed, and the author must review the final claims.
