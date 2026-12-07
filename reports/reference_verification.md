# Reference Verification

Bibliographic metadata were checked against primary records where available: NIST publications, IETF RFC records, arXiv records, publisher/venue records, and the publishers' own research pages. Earlier repository auditing had also checked the original bibliography against Crossref and the relevant primary indexes. This revision keeps only references used in the preprint and adds clearly labeled contextual sources.

## Standards and methods

- NIST FIPS 203, 204, and 205 are the 2024 ML-KEM, ML-DSA, and SLH-DSA standards. Titles and identifiers match NIST records.
- NIST IR 8547 is titled *Transition to Post-Quantum Cryptography Standards*. The final report was published October 27, 2026, and lists Dustin Moody, Ray Perlner, Andrew Regenscheid, Angela Robinson, and David Cooper. DOI: 10.6028/NIST.IR.8547.
- RFC 10024 is *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*, published August 2026. Its IETF record defines X25519MLKEM768, SecP256r1MLKEM768, and SecP384r1MLKEM1024.
- Manski's 1990 paper supports worst-case/best-case bounds without a missing-at-random assumption. Little and Rubin's third edition supports the missing-data terminology and the limit that observed data alone cannot distinguish MAR from MNAR.

## PQ-TLS measurement literature

- Delgado, arXiv:2605.02978, is titled *Observability for Post-Quantum TLS Readiness: A Multi-Surface Evidence Framework*. The arXiv record confirms José Luis Delgado and the paper's separation of session negotiation, endpoint capability, certificate evidence, and missing observations.
- Dubey and Varshney, arXiv:2606.16473, is titled *Measurement Study of Post-Quantum Readiness of Internet: 2026*. The record lists both authors and reports measurements over 32,011 domains. It is cited as a preprint.
- Wickramasinghe, Li, Jha, and Shaghaghi, arXiv:2607.29005, is titled *Mind the Gap: Policy vs Reality in Post-Quantum TLS Deployment*. Its abstract reports more than two billion TLS handshakes across one million domains and 11 vantage points over three rounds. The bibliography labels the arXiv version rather than assigning an unverified venue.
- Loizou and Ghadafi, arXiv:2608.02147, is titled *Measuring Post-Quantum TLS Deployment Across UK Internet Sectors*. The record reports 4,665 UK organizations and compares HTTPS with SMTP endpoints. It explicitly cautions that public endpoint support is not a complete measure of organizational migration.
- F5 Labs' *2026 State of PQC on the Web* is a company research report dated September 22, 2026. It is identified as an industry report, not peer-reviewed literature; the preprint uses it only as contextual evidence.
- The Australian PQC Observatory is a public-interest UNSW measurement project with monthly aggregate web and email observations. It is cited as an observatory, not a paper.
- Jan Schaumann's *Sites Using PQC (September 2026)* is a personal blog post describing a periodic scan of popular domains. The direct page was blocked to the research browser, but the post title/date appear in an RSS listing and it is cited in the Loizou-Ghadafi bibliography. It is included only as practitioner context, without using its adoption percentage as a paper result.

## Items removed from the manuscript bibliography

The earlier bibliography included citations for Sobol analysis, CVSS scoring, and general internet scanning that no longer support methods retained in the paper. Those references were removed from the manuscript rather than left unused. The previous verification report documented the original reference checks; the current bibliography contains only citations used in the revised text.

## Key source links

- [NIST IR 8547 final record](https://csrc.nist.gov/pubs/ir/8547/final)
- [RFC 10024 IETF record](https://datatracker.ietf.org/doc/rfc10024/)
- [Delgado arXiv record](https://arxiv.org/abs/2605.02978)
- [Dubey and Varshney arXiv record](https://arxiv.org/abs/2606.16473)
- [Wickramasinghe et al. arXiv record](https://arxiv.org/abs/2607.29005)
- [Loizou and Ghadafi arXiv record](https://arxiv.org/abs/2608.02147)
- [F5 Labs report](https://www.f5.com/labs/articles/2026-state-of-pqc-on-the-web)
- [Australian PQC Observatory](https://cgi.cse.unsw.edu.au/~aupqc/)
- [Schaumann periodic scan](https://www.netmeister.org/blog/pqc-use-2026-09.html)
