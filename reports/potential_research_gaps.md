# Potential research gaps supported by the available data

This list identifies testable measurement questions. It does not assert academic novelty. Reports and figures aggregate across websites; they contain no institution-specific weakness roster.

## 1. How stable are readiness measurements for the same website across scans?

The dataset has 8 snapshots, 570 pseudonymous websites and 3,918 website-snapshot observations over 39 days. The first transition drops 81 initial sites and adds 75; the later roster stays fixed at 489. Comparing the stable second-snapshot roster with the latest gives 489 matched sites, of which 442 were reachable at both endpoints. Among those, default-PQ changes were 28 upward and 2 downward; the exact paired binomial p-value is 8.68e-07 (exploratory only, with clustered infrastructure and a short window). A defensible analysis should model site-level repeated measures and treat scan failures separately.

## 2. How often does capability exceed default negotiation, and does that vary by sector or edge classification?

The source includes the default handshake group plus separate X25519MLKEM768 and alternative-hybrid probes. In the latest snapshot, 0 reachable records pass at least one hybrid support probe without a hybrid selected in the observed default handshake. Across earlier snapshots that count reaches 7; the reverse difference, a default hybrid without a successful dedicated support probe, reaches 8. 9 records in the series use the scanner's compatibility fallback, which is marked in probe detail although the boolean default outcome is true. This permits a direct comparison of probe support and default negotiation only when the fallback annotation is handled. Latest sector counts range from 15 to 95; CDN detection is inferred from response headers and 53.6% of reachable latest records have an unknown CDN classification, so CDN-stratified findings require explicit unknown classes and cautious interpretation.

## 3. How sensitive are readiness conclusions to score design and missingness?

The source describes its headline grade as key-exchange-only, while its grading rule also uses certificate-chain validity as a fail gate. The latest snapshot has 276 default-hybrid observations, but 274 A/A+ grades; 2 default-hybrid records have invalid certificates and grade F. Certificate signature algorithms remain classical per the project's WebPKI documentation and are not scored for quantum resistance. The HNDL score combines an exposure category with assumed shelf life and a hard-coded sector weight; no observed confidentiality class or record-level sensitivity validation is supplied. The data supports sensitivity analyses of rankings, alternate treatment of failures, and score-component contributions, but cannot establish criterion validity against actual organizational data sensitivity.

## Verified interpretation issues (not unsupported flaw claims)

- **Failed observations and zero risk:** the Go scoring function deliberately returns zero exposure for an ungraded grade. The JSON schema simultaneously requires unreachable records to have a null grade and an error object. Thus zero is a coding convention; treating it as an observed zero-risk measurement would be a downstream analysis error.
- **Certificates:** the README says certificate algorithms are classical and do not affect the grade; the implementation still uses certificate-chain validity as a fail gate. Certificate signature algorithms are available for a separate authentication-readiness analysis, but the score is not a full-stack PQC readiness score.
- **Sector assumptions:** sector weights and default shelf lives are explicit constants in the source. They are suitable for sensitivity analysis, not empirically observed individual data properties.
- **CDN/hosting:** CDN values come from response-header heuristics, include other and explicit unknown classes, and reflect the public edge. The dataset does not provide verified origin hosting or origin TLS measurements.
- **Classification and sampling:** sector/subsector stability and per-sector denominators are directly testable; current snapshots contain a bounded, non-probability target list with uneven sector counts.

## Three strongest testable research questions

1. **Within-site measurement reliability:** How stable are reachability, negotiated group and grade across repeated snapshots after separating observed transitions from failed probes and the first-snapshot roster revision?
2. **Capability-to-deployment gap:** How often do dedicated PQ probes succeed while default negotiation stays classical, and how does that gap vary across the eight snapshots, sectors and observed CDN categories?
3. **Score robustness:** How much do readiness/HNDL rankings and aggregate conclusions change under plausible shelf-life/sector-weight choices, explicit certificate-authentication dimensions, and alternate treatments of unreachable observations? How does the invalid-certificate grade rule change headline adoption relative to observed default PQ negotiation?

These questions are measurable with fields already present, subject to the short observation window, target-list selection, dependence across sites and lack of an external ground-truth sensitivity measure.
