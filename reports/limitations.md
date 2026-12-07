# Limitations

- The website roster is curated, sector counts are unbalanced, and the sample is not representative of all Indian websites or organizations.
- The study spans 39 days. The first snapshot has a different roster, and the scanner implementation changed between the first two snapshots while its version string remained the same.
- The scan sees one public HTTPS endpoint. It may reach a CDN edge rather than an origin and does not measure email, internal traffic, APIs, or data-retention practices.
- Provider classification uses response-header heuristics. Website ownership and independent organizational decisions are not observed.
- The cluster-robust standard error depends on a small number of large groups and a chosen treatment of unclassified endpoints. The result is diagnostic and approximate.
- The 13 score scenarios are selected examples, not a probability distribution. Their conclusions depend on the tested assumptions. Sector-specific lifetime values are analyst choices, not measured retention periods.
- The dataset contains no breach outcomes or organization-verified data-sensitivity labels. The HNDL score is not a calibrated probability of compromise.
- Website identifiers are deterministic hashes of a public roster. They are pseudonymous rather than anonymous.
