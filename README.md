# Uncertainty in Public Post-Quantum TLS Readiness Measures

This project is an independent, reproducible secondary audit of the public Q-Day India TLS dataset. It checks how missing scans, shared infrastructure, and score assumptions affect public post-quantum readiness summaries. No live scans or probes were run.

The pinned archive contains 3,918 scan records for 570 distinct websites across eight snapshots from October 21 to November 30, 2026. The seven later snapshots use the same 489-site panel. Raw snapshots are downloaded locally from pinned upstream commits and preserved as received. Snapshot labels follow upstream filenames; the full measurement interval is approximately 40 days.

## Main findings

- In the October 22–26 transition, 35 of 225 previously classical endpoints became unreachable (15.6%), compared with 3 of 251 PQ-default endpoints (1.2%). The unadjusted exploratory Fisher test gives p = 1.75 × 10⁻⁹. Shared infrastructure may violate endpoint independence; the observed difference is descriptive and does not establish causation.
- On November 30, 276 of 446 reachable endpoints used default hybrid PQ key exchange. The other 43 of 489 sites were unobserved. Counting every missing site as classical or PQ-enabled gives cohort adoption bounds of 56.4% to 65.2%.
- If a downstream analyst averages raw JSON without filtering unreachable records, the government mean HNDL score falls from 54.55 to 37.89 because the schema stores zero for missing scores. The upstream dashboard excludes ungraded records; this is a missing-data warning for secondary analyses.
- The latest cohort has 446 reachable endpoints overall. Header heuristics assigned one of five header-based categories to 207 endpoints; 239 were unclassified. Of 276 PQ-default endpoints, 198 had one of those labels. The labels describe observed public edges, not independently verified organization decisions.
- Eleven of 28 persistent classical-to-PQ transitions in the stable panel shared a volt-adc proxy banner. This is consistent with a common infrastructure rollout, but does not prove causation or organization-level action.
- The scoring pipeline compares 13 fixed scenarios: one upstream baseline, three literature-informed choices, and nine hypothetical stress tests. The literature-informed scenarios kept broad sector ordering stable (Kendall rank agreement at least 0.956; maximum movement one position). Some middle sectors moved by up to three positions in the stress tests. These results depend on the selected values and are not probabilities or calibrated risks.
- Across 3,607 reachable scans, no post-quantum certificate signature was observed. In the latest snapshot, two endpoints used default PQ key exchange but received grade F because their certificate chains were invalid.

## Security context

Hybrid TLS key exchange can protect a session's confidentiality against future decryption of recorded traffic. Certificate signatures provide authentication and concern future impersonation. These are different properties. A public TLS scan measures the endpoint reached by the probe, which can be a CDN edge or reverse proxy; it does not establish the organization's origin, internal network, email security, or data-retention practice.

## Reproduce

Use Python 3.13.7 and the exact package versions in requirements.txt. From this directory:

    python -m venv .venv
    # Windows: .venv\Scripts\activate
    # Linux/macOS: source .venv/bin/activate
    python -m pip install -r requirements.txt
    python -m scripts.download_data
    python -m scripts.validate_data
    python -m scripts.preprocess
    python -m scripts.verify_raw_recomputation
    python -m scripts.missingness_analysis
    python -m scripts.sensitivity_analysis
    python -m scripts.temporal_analysis
    python -m scripts.uncertainty_framework
    python -m scripts.generate_figures
    python -m pytest -v
    cd paper
    tectonic main.tex

Run the download step on a fresh clone; raw snapshots and the processed site-level table are intentionally excluded from the current release tree. The analysis never edits raw snapshots. Bootstrap steps use the fixed seed 20261206. The 13 scenario comparisons are deterministic.

## Repository contents

- paper: LaTeX manuscript and bibliography. Rebuild the PDF from the revised source; the previous compiled PDF is not the revised manuscript.
- data: upstream pin, schema, and aggregate provenance manifest; raw and processed site-level files are generated locally.
- scripts: validation, sanitization, score recomputation, missingness analysis, scenario comparisons, temporal analysis, and figure generation.
- results: regenerated aggregate tables, summaries, audit records, and four figures.
- reports: data audit, literature review, reference verification, limitations, corrections log, and revision audit.
- INTERVIEW_GUIDE.md: 15 likely research interview questions and concise answers.
- tests: automated reproducibility and invariant checks.

## Privacy, ethics, and AI disclosure

The processed table removes hostnames, IP addresses, and organization-specific banners. Its stable website identifiers are hashes of a public target list, so they remain pseudonymous. This paper reports aggregate results only. The current release tree excludes raw and processed site-level records. Earlier Git history may still contain them; this change is not a history purge. Do not redistribute site-level outputs.

Generative AI assistance was used during code editing, analysis refactoring, literature organization, and prose revision. The analysis is reproducible from pinned inputs and scripts. The author remains responsible for reviewing the final manuscript and claims before submission.
