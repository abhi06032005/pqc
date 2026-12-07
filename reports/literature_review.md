# Related Work Review

## PQC standards and threat model

NIST FIPS 203, 204, and 205 standardize ML-KEM, ML-DSA, and SLH-DSA. NIST IR 8547 describes transition planning, and RFC 10024 specifies three hybrid TLS 1.3 key-agreement groups. Mosca's work motivates prioritizing data that must remain confidential for a long time. These sources support the threat context, but they do not provide verified retention periods for each sector in the Q-Day India dataset.

## TLS implementation and measurement

Sikeridis et al. measured the performance of post-quantum authentication and TLS handshakes. Sosnowski et al.'s DissecTLS shows why a scanner may need multiple probes to distinguish default negotiation from server capability. Delgado's 2026 evidence framework separates session, capability, certificate, and missing-observation evidence. These works establish useful measurement distinctions; the present audit applies them to an existing public scoring dataset rather than proposing a scanner.

## Public deployment and infrastructure

Wickramasinghe et al. measured one million domains over three rounds from 11 locations and reported that managed providers drove much of the observed TLS deployment. Dubey and Varshney studied 32,011 domains. Loizou and Ghadafi examined HTTPS and email across 4,665 UK organizations; their results emphasize that support on public endpoints is not full organizational migration. These preprints already establish broad public deployment measurement and provider concentration. This audit does not claim those findings as novel.

F5 Labs' 2026 report is a company research report based on a one-million-domain scan. It is relevant industry context, but the revised paper labels it as non-peer-reviewed material and does not rely on its more speculative organizational claims.

The Australian PQC Observatory presents monthly aggregate measurements across Australian web and email endpoints. It is an ongoing public-interest measurement program rather than a conventional study paper.

Jan Schaumann has posted repeated scans of popular-domain lists. The September 2026 post is practitioner context, not a peer-reviewed or directly comparable longitudinal cohort. The browser could not open the primary page, so the revision avoids repeating its percentage and records the access limitation.

## What this audit adds

The work adds an independent raw-data scoring check, a posture-stratified scan-attrition comparison, worst-case/best-case missingness bounds, a 13-scenario audit of the dataset's composite score, and a cautious check of provider-associated clustering. It is an audit of one public dataset and does not claim a new measurement paradigm or validated risk model.
