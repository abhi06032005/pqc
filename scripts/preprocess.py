"""Flatten source snapshots into a longitudinal, sanitized pseudonymous dataset and audit re-identification risks."""
from __future__ import annotations

import json
import re

import pandas as pd

from scripts.common import (
    MANIFEST_PATH,
    MASTER_PATH,
    PROCESSED,
    REDACT_HTTP_SERVERS,
    RESULTS,
    flatten_observation,
    scan_json_files,
)

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"\[[0-9a-fA-F:]{3,}\]")


def audit_pseudonymization(raw_df: pd.DataFrame, sanitized_df: pd.DataFrame, hosts: set[str]) -> dict[str, object]:
    """Quantify pre-sanitization leaks, post-sanitization residual leaks, and quasi-identifier singling-out."""
    def count_leaks(df: pd.DataFrame) -> dict[str, dict[str, int]]:
        leaks: dict[str, dict[str, int]] = {}
        for col in ("error_detail", "cert_validation_error", "http_server"):
            series = df[col].fillna("").astype(str)
            host_hits = int(series.str.lower().apply(lambda v: bool(v) and any(h in v for h in hosts)).sum())
            ipv4_hits = int(series.apply(lambda v: bool(IPV4_RE.search(v))).sum())
            ipv6_hits = int(series.apply(lambda v: bool(IPV6_RE.search(v))).sum())
            org_server_hits = int(series.isin(REDACT_HTTP_SERVERS).sum()) if col == "http_server" else 0
            leaks[col] = {
                "raw_host_rows": host_hits,
                "ipv4_rows": ipv4_hits,
                "ipv6_rows": ipv6_hits,
                "org_banner_rows": org_server_hits,
            }
        return leaks

    latest_id = sanitized_df["source_snapshot_id"].max()
    lat = sanitized_df[sanitized_df["source_snapshot_id"] == latest_id].copy()
    lat_reach = lat[lat["reachable"].astype(str).str.lower() == "true"]
    qi_all_cols = ["sector", "subsector", "cert_issuer", "cert_not_after", "http_server", "http_cdn_status"]
    qi_min_cols = ["sector", "subsector", "cert_issuer", "cert_not_after"]

    qi_all_counts = lat.fillna("<NA>").groupby(qi_all_cols).size()
    qi_min_counts = lat_reach.fillna("<NA>").groupby(qi_min_cols).size()

    return {
        "total_observations": int(len(sanitized_df)),
        "unique_websites": int(sanitized_df["website_id"].nunique()),
        "raw_host_count": int(len(hosts)),
        "pre_sanitization_leaks": count_leaks(raw_df),
        "post_sanitization_leaks": count_leaks(sanitized_df),
        "website_id_hashing": {
            "algorithm": "unsalted_sha256_of_lowercase_host",
            "public_roster_reversible": True,
            "reversible_sites_from_raw_roster": int(len(hosts)),
            "note": "Deterministic unsalted SHA-256 enables exact longitudinal linkage locally, but any party with the public Q-Day-India target roster can invert 100% of website_id values.",
        },
        "quasi_identifier_uniqueness_latest_snapshot": {
            "snapshot_id": str(latest_id),
            "total_sites": int(len(lat)),
            "reachable_sites": int(len(lat_reach)),
            "unique_on_sector_subsector_issuer_expiry_server_cdn": int((qi_all_counts == 1).sum()),
            "unique_pct_all_latest": round(100.0 * float((qi_all_counts == 1).sum()) / len(lat), 3),
            "reachable_unique_on_sector_subsector_issuer_expiry": int((qi_min_counts == 1).sum()),
            "reachable_unique_pct_latest": round(100.0 * float((qi_min_counts == 1).sum()) / len(lat_reach), 3),
        },
    }


def build_master() -> pd.DataFrame:
    """Build sanitized master_dataset.csv from preserved raw JSON snapshots and emit pseudonymization audit."""
    manifest = pd.read_csv(MANIFEST_PATH, dtype=str).fillna("")
    dated = manifest[manifest["record_type"] == "dated_snapshot"]
    raw_rows: list[dict[str, object]] = []
    sanitized_rows: list[dict[str, object]] = []
    hosts: set[str] = set()

    for item in dated.to_dict("records"):
        source = PROCESSED.parent.parent / item["raw_file"]
        scan = json.loads(source.read_text(encoding="utf-8"))
        for record in scan["results"]:
            hosts.add(record["host"].lower())
            raw_rows.append(flatten_observation(scan, record, item, sanitize=False))
            sanitized_rows.append(flatten_observation(scan, record, item, sanitize=True))

    raw_df = pd.DataFrame(raw_rows)
    frame = pd.DataFrame(sanitized_rows)
    frame.sort_values(["measurement_timestamp", "website_id"], inplace=True, ignore_index=True)

    audit = audit_pseudonymization(raw_df, frame, hosts)
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "pseudonymization_audit.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")

    MASTER_PATH.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(MASTER_PATH, index=False, encoding="utf-8")
    return frame


def main() -> None:
    frame = build_master()
    print(
        f"Wrote {len(frame):,} sanitized observations for {frame['website_id'].nunique():,} "
        f"pseudonymous websites across {frame['source_snapshot_id'].nunique()} snapshots."
    )


if __name__ == "__main__":
    main()
