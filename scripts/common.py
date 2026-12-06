"""Shared paths, schema helpers, and source-faithful field mapping."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
PROCESSED = ROOT / "data" / "processed"
REPO = ROOT / "data" / "source_repo"
RESULTS = ROOT / "results"
REPORTS = ROOT / "reports"
MANIFEST_PATH = PROCESSED / "source_manifest.csv"
MASTER_PATH = PROCESSED / "master_dataset.csv"
SCHEMA_PATH = REPO / "schemas" / "scan.schema.json"

# These are source JSON leaf paths. Optional or null values remain missing in CSV.
SOURCE_COLUMNS: dict[str, str] = {
    "sector": "sector", "subsector": "subsector",
    "verified": "verified", "shelf_life_years": "shelfLifeYears",
    "reachable": "reachable", "error_code": "error.code", "error_detail": "error.detail",
    "grade": "grade", "hndl_risk": "hndlRisk", "hygiene_flags": "hygieneFlags",
    "tls_max_version": "tls.maxVersion", "tls_default_group": "tls.defaultGroup",
    "tls_pq_x25519mlkem768": "tls.pqHybrid.x25519mlkem768",
    "tls_pq_secp256r1mlkem768": "tls.pqHybrid.secp256r1mlkem768",
    "tls_pq_secp384r1mlkem1024": "tls.pqHybrid.secp384r1mlkem1024",
    "tls_legacy_enabled": "tls.legacyEnabled", "tls_cipher_suite": "tls.cipherSuite",
    "tls_alpn": "tls.alpn", "cert_key_algorithm": "cert.keyAlgorithm",
    "cert_key_size": "cert.keySize", "cert_curve": "cert.curve",
    "cert_signature_algorithm": "cert.signatureAlgorithm", "cert_issuer": "cert.issuer",
    "cert_not_after": "cert.notAfter", "cert_chain_signature_algorithms": "cert.chainSignatureAlgorithms",
    "cert_valid": "cert.valid", "cert_validation_error": "cert.validationError",
    "http_hsts": "http.hsts", "http_server": "http.server", "http_cdn": "http.cdn",
    "probe_default_ok": "probes.default.ok", "probe_default_detail": "probes.default.detail",
    "probe_pq_only_ok": "probes.pqOnly.ok", "probe_pq_only_detail": "probes.pqOnly.detail",
    "probe_pq_alt_ok": "probes.pqAlt.ok", "probe_pq_alt_detail": "probes.pqAlt.detail",
    "probe_tls13_ok": "probes.tls13.ok", "probe_tls13_detail": "probes.tls13.detail",
    "probe_legacy_ok": "probes.legacy.ok", "probe_legacy_detail": "probes.legacy.detail",
    "probe_head_ok": "probes.head.ok", "probe_head_detail": "probes.head.detail",
}

FIELD_META: dict[str, tuple[str, str, str]] = {
    "measurement_timestamp": ("scannedAt", "string/date-time", "Source measurement timestamp (UTC)."),
    "measurement_date": ("scannedAt", "date", "UTC calendar date derived from scannedAt."),
    "snapshot_label_date": ("data/scans/YYYY-MM-DD.json", "date", "Date label in the source snapshot path."),
    "source_snapshot_id": ("data/scans/YYYY-MM-DD.json", "string", "Stable source snapshot label."),
    "source_commit": ("git history", "SHA", "Commit that last added/modified this dated snapshot."),
    "source_sha256": ("raw snapshot bytes", "SHA-256", "Checksum of the preserved JSON file."),
    "grading_code_sha256": ("scanner/internal/grade/grade.go", "SHA-256", "Checksum of scoring code at the snapshot commit."),
    "scanner_version": ("scannerVersion", "string", "Scanner version recorded in the scan file."),
    "go_version": ("goVersion", "string", "Go version recorded in the scan file."),
    "website_id": ("host", "string", "Stable SHA-256 pseudonym derived from source hostname; hostname itself is omitted."),
}

def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()

def parse_timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))

def get_path(value: dict[str, Any], dotted: str) -> Any:
    current: Any = value
    for part in dotted.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current

def csv_value(value: Any) -> Any:
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return value

def flatten_observation(scan: dict[str, Any], row: dict[str, Any], manifest_row: dict[str, Any]) -> dict[str, Any]:
    import hashlib
    host = row["host"]
    timestamp = scan["scannedAt"]
    result: dict[str, Any] = {
        "measurement_timestamp": timestamp,
        "measurement_date": parse_timestamp(timestamp).date().isoformat(),
        "snapshot_label_date": Path(manifest_row["source_path"]).stem,
        "source_snapshot_id": Path(manifest_row["raw_file"]).stem,
        "source_commit": manifest_row["commit_sha"],
        "source_sha256": manifest_row["sha256"],
        "grading_code_sha256": manifest_row["grading_code_sha256"],
        "scanner_version": scan["scannerVersion"],
        "go_version": scan["goVersion"],
        "website_id": "site_" + hashlib.sha256(host.encode("utf-8")).hexdigest(),
    }
    for column, source_path in SOURCE_COLUMNS.items():
        result[column] = csv_value(get_path(row, source_path))
    return result

def scan_json_files() -> list[Path]:
    return sorted(p for p in RAW.glob("*.json") if p.name != "latest.json")
