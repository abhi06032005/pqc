# PQC readiness measurement audit: India

Phase 1 research workspace for “How Reliable Are Post-Quantum Readiness Scores? A Measurement-Based Study of India's Digital Infrastructure.” This project audits the public Q-Day India TLS measurement dataset. It does not run the source scanner or probe live websites.

## Contents

- data/source_repo: full upstream clone, including code, schema, docs, licence, and Git history.
- data/raw: byte-for-byte snapshot files recovered from the commits that contain them; latest.json is retained as a separate source alias.
- data/processed/master_dataset.csv: one row per website-snapshot observation. Hostnames are replaced with stable SHA-256 pseudonyms; raw JSON retains the original source values.
- data/processed/source_manifest.csv: repository path/URL, commit, measurement date, scanner versions, grading-source checksum, and source-file SHA-256.
- results: data dictionary, missingness and snapshot summaries, and aggregate exploratory figures.
- reports: data audit and evidence-based research-gap assessment.

The upstream code is MIT licensed; see data/source_repo/LICENSE. The upstream README states that scan data in data/ is licensed CC BY 4.0. Raw source records remain unmodified. The processed dataset is a local research artifact; publish only aggregate results. Pseudonymous website IDs are stable and may be re-identified from the public target roster.

## Reproduce

Python 3.10+ is recommended. From this directory:

    py -3 -m pip install -r requirements.txt
    py -3 -m scripts.download_data
    py -3 -m scripts.validate_data
    py -3 -m scripts.preprocess
    py -3 -m scripts.explore
    py -3 -m pytest

download_data.py reads the local clone's complete Git history and retrieves snapshot bytes with git show. If the clone is absent it clones the public source repository. No scanner executable is invoked by this pipeline.

## Key measurement semantics

reachable is the measurement status. Unreachable records have grade null but upstream hndlRisk zero because the score function assigns zero exposure to an ungraded result. Always exclude unreachable rows from score summaries; zero is not an observed risk estimate. Grades cover TLS key exchange, not a full cryptographic inventory. Certificate algorithm fields are measured separately and do not affect the published grade. shelfLifeYears and sector weights are assumptions in the upstream scoring code, not direct measurements of the sensitivity of an organization's data.

Repeated website rows are dependent observations. Snapshot-level trends use reachable denominators and report the window and cohort; sector counts are not population weights. CDN labels are heuristic response-header classifications for the public edge, not verified origin hosting. No academic novelty claim is made, and no preprint is included.
