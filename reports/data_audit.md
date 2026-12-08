# Data audit

## Scope and provenance

This audit covers the public [Q-Day India repository](https://github.com/JyotirmoyLaha/Q-Day-India) website TLS measurement dataset. It preserves dated JSON files from their pinned historical Git commits and the latest.json alias under data/raw; checksums and commit provenance are in source_manifest.csv and data/dataset_pin.json. No scanner or live website probe was run. The upstream source code is [MIT licensed](https://github.com/JyotirmoyLaha/Q-Day-India/blob/5d6293e6c1ed91560cfeb0b385ef089a6c0ee633/LICENSE); the README states that files under data/ are licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Method references at the latest measurement commit: [README and grade description](https://github.com/JyotirmoyLaha/Q-Day-India/blob/5d6293e6c1ed91560cfeb0b385ef089a6c0ee633/README.md), [scan JSON schema](https://github.com/JyotirmoyLaha/Q-Day-India/blob/5d6293e6c1ed91560cfeb0b385ef089a6c0ee633/schemas/scan.schema.json), [grading and HNDL implementation](https://github.com/JyotirmoyLaha/Q-Day-India/blob/5d6293e6c1ed91560cfeb0b385ef089a6c0ee633/scanner/internal/grade/grade.go), [scanner probe assembly](https://github.com/JyotirmoyLaha/Q-Day-India/blob/5d6293e6c1ed91560cfeb0b385ef089a6c0ee633/scanner/internal/scan/scan.go), and [measurement/scoring specification](https://github.com/JyotirmoyLaha/Q-Day-India/blob/5d6293e6c1ed91560cfeb0b385ef089a6c0ee633/PROJECT_SPEC.md#54-grading).

## Dataset size

- Dated snapshots: **8**; timestamps run from 2026-10-21T16:35:02Z to 2026-11-30T13:47:19Z (approximately 40 days).
- Website observations: **3,918**; unique pseudonymous website IDs: **570**; source sectors: **10**.
- Source JSON leaf fields observed: **47** (see data_dictionary.csv).
- Unreachable observations: **311 / 3,918 (7.94%)**. These are failed/missing TLS measurements, not zero-risk outcomes.
- Duplicate website rows within a snapshot: **0**; websites whose sector changed across observations: **0**; whose non-null subsector changed: **0**.

## Validation and scoring audit

All preserved dated snapshots were validated against the upstream scan schema, the pinned dataset manifest, and upstream Git commits; duplicate hosts and grade/reachability contradictions were checked. Recomputed source grades disagree in **0** observations and recomputed HNDL scores disagree in **0**. The upstream grading implementation SHA-256 was consistent across **1** distinct version(s) in the measurement commits, whereas `scanner/internal/scan/scan.go` changed between `2026-10-21` and `2026-10-22` (adding timeout retries and compatibility fallback) despite `scannerVersion` remaining `1.0.0`.

The source labels the headline grade as **key-exchange-only**. Its implementation also uses certificate-chain validity as a fail gate, while certificate quantum resistance does not enter the score. The schema records TLS version, selected/default key-exchange group, three hybrid support flags, individual probe outcomes, certificate key/signature algorithms, CDN label, HTTP server header, HSTS, and failure reasons. It does not encode an explicit per-record sensitivity class or independently validated data-retention lifetime; the stored shelfLifeYears and sector weights are assumptions used by the HNDL function. TLS measurements describe the public endpoint/edge and do not establish origin or internal-link posture.

The source code maps an ungraded/null grade to HNDL exposure 0, so failed observations also store hndlRisk: 0. Across the study there are **311** such failed rows; in the latest snapshot 43 unreachable rows have zero HNDL score. Separately, 2073 reachable rows across all snapshots (274 in the latest) also score zero, consistent with A/A+ exposure. The source schema preserves reachable=false and grade=null, so zero must never be read as evidence that a failed site is safe. Phase 2 analyses explicitly separate missingness bounds and mask unreachable rows from observed averages.

## Latest snapshot (aggregate only)

- Reachable: 446 / 489; default hybrid observed: 276 / 446 reachable (61.88%).
- Any dedicated hybrid support probe succeeded: 276 / 446 reachable.
- Of reachable records, 0 support a probed hybrid without a hybrid selected in the default handshake.
- Across snapshots, support-without-default appeared in 4 snapshots (maximum 7 reachable records in one snapshot); default-hybrid-without-a-successful-dedicated-support-probe appeared in 4 snapshots (maximum 8).
- The Go scanner records a compatibility fallback as probe_default.ok=true and appends a detail saying the server rejected the default ClientHello. That annotation appears in 9 reachable observations across the series (1 in the latest); read the detail rather than treating the boolean alone as a normal default-handshake result.
- The grade implementation also requires a valid certificate chain for any passing grade. In the latest snapshot, 276 reachable records negotiated a hybrid by default; 274 received A/A+, and 2 hybrid-default records had invalid certificate chains and grade F. Interpret this headline as a key-exchange score with a certificate-validity gate.
- HNDL values are the source formula output; they are not empirically calibrated estimates of an organization's data risk.

## Limitations

The evidence covers a target list, one public TLS endpoint per hostname, eight snapshots over approximately 40 days, and one recorded Go scanner version string despite an upstream scanner code change between snapshots 1 and 2. The initial two snapshots have roster differences: 81 initial sites disappear and 75 enter; the roster is unchanged across later snapshots (True). Repeated rows for one website are dependent; temporal comparisons therefore use the stable roster beginning with 2026-10-22, and require site-level and infrastructure-cluster-aware methods. Sector counts are imbalanced, reachability varies sharply across vantage points and sectors, CDN labels are heuristic response-header classifications with 53.59% unknown among reachable latest sites (distinguishing no header match vs HEAD failure), and traffic may terminate at a CDN rather than the origin. See Phase 2 reports for detailed experiments.
