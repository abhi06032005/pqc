"""Shared paths, schema helpers, provenance verification, and security-dimension classifiers."""
from __future__ import annotations

import hashlib
import json
import math
import re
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
PINNED_SCHEMA_PATH = ROOT / "data" / "pinned_scan.schema.json"
PIN_PATH = ROOT / "data" / "dataset_pin.json"

PQ_GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
GRADES = ["A+", "A", "B", "C", "D", "F"]
KNOWN_CDNS = {"cloudflare", "akamai", "cloudfront", "fastly", "other"}

# Exact upstream defaults from scanner/internal/grade/grade.go
SECTOR_DEFAULTS: dict[str, int] = {
    "banking": 10,
    "payments": 7,
    "government": 25,
    "stock_broking": 10,
    "insurance": 15,
    "healthcare": 25,
    "telecom": 5,
    "ecommerce": 3,
    "education": 5,
    "media": 1,
    "other": 10,
}

SECTOR_WEIGHTS: dict[str, float] = {
    "government": 1.0,
    "healthcare": 1.0,
    "banking": 0.9,
    "insurance": 0.8,
    "stock_broking": 0.8,
    "payments": 0.8,
    "telecom": 0.6,
    "education": 0.5,
    "ecommerce": 0.4,
    "media": 0.2,
    "other": 0.5,
}

# Custom HTTP Server headers observed to leak institutional/service identities.
REDACT_HTTP_SERVERS: set[str] = {
    "BandhanBank_Cloud1",
    "BandhanBank_Cloud2",
    "CEIR",
    "DigiLocker",
    "FreeCharge",
    "GoIServer",
    "IITGServer",
    "IPPB",
    "Jio Platforms Ltd",
    "Negd-Server",
    "PayU",
    "Unacademy",
    "dinamalar",
}

# Source JSON leaf paths copied to processed CSV.
SOURCE_COLUMNS: dict[str, str] = {
    "sector": "sector",
    "subsector": "subsector",
    "verified": "verified",
    "shelf_life_years": "shelfLifeYears",
    "reachable": "reachable",
    "error_code": "error.code",
    "error_detail": "error.detail",
    "grade": "grade",
    "hndl_risk": "hndlRisk",
    "hygiene_flags": "hygieneFlags",
    "tls_max_version": "tls.maxVersion",
    "tls_default_group": "tls.defaultGroup",
    "tls_pq_x25519mlkem768": "tls.pqHybrid.x25519mlkem768",
    "tls_pq_secp256r1mlkem768": "tls.pqHybrid.secp256r1mlkem768",
    "tls_pq_secp384r1mlkem1024": "tls.pqHybrid.secp384r1mlkem1024",
    "tls_legacy_enabled": "tls.legacyEnabled",
    "tls_cipher_suite": "tls.cipherSuite",
    "tls_alpn": "tls.alpn",
    "cert_key_algorithm": "cert.keyAlgorithm",
    "cert_key_size": "cert.keySize",
    "cert_curve": "cert.curve",
    "cert_signature_algorithm": "cert.signatureAlgorithm",
    "cert_issuer": "cert.issuer",
    "cert_not_after": "cert.notAfter",
    "cert_chain_signature_algorithms": "cert.chainSignatureAlgorithms",
    "cert_valid": "cert.valid",
    "cert_validation_error": "cert.validationError",
    "http_hsts": "http.hsts",
    "http_server": "http.server",
    "http_cdn": "http.cdn",
    "probe_default_ok": "probes.default.ok",
    "probe_default_detail": "probes.default.detail",
    "probe_pq_only_ok": "probes.pqOnly.ok",
    "probe_pq_only_detail": "probes.pqOnly.detail",
    "probe_pq_alt_ok": "probes.pqAlt.ok",
    "probe_pq_alt_detail": "probes.pqAlt.detail",
    "probe_tls13_ok": "probes.tls13.ok",
    "probe_tls13_detail": "probes.tls13.detail",
    "probe_legacy_ok": "probes.legacy.ok",
    "probe_legacy_detail": "probes.legacy.detail",
    "probe_head_ok": "probes.head.ok",
    "probe_head_detail": "probes.head.detail",
}

FIELD_META: dict[str, tuple[str, str, str]] = {
    "measurement_timestamp": ("scannedAt", "string/date-time", "Source measurement timestamp (UTC)."),
    "measurement_date": ("scannedAt", "date", "UTC calendar date derived from scannedAt."),
    "snapshot_label_date": ("data/scans/YYYY-MM-DD.json", "date", "Date label in the source snapshot path."),
    "source_snapshot_id": ("data/scans/YYYY-MM-DD.json", "string", "Stable source snapshot label."),
    "source_commit": ("git history", "SHA", "Commit that last added/modified this dated snapshot."),
    "source_sha256": ("raw snapshot bytes", "SHA-256", "Checksum of the preserved JSON file."),
    "grading_code_sha256": ("scanner/internal/grade/grade.go", "SHA-256", "Checksum of scoring code at the snapshot commit."),
    "scan_code_sha256": ("scanner/internal/scan/scan.go", "SHA-256", "Checksum of scan orchestration code at the snapshot commit."),
    "scanner_version": ("scannerVersion", "string", "Scanner version recorded in the scan file."),
    "go_version": ("goVersion", "string", "Go version recorded in the scan file."),
    "website_id": ("host", "string", "Unsalted SHA-256 pseudonym derived from source hostname; hostname itself is omitted."),
    "http_cdn_status": ("http.cdn + reachable + probes.head.ok", "string", "Preserved CDN classification distinguishing unknown_no_header_match, unknown_head_failed, and unreachable."),
    "compat_fallback_used": ("probes.default.detail", "boolean", "Whether P1 fell back to classical compatibility handshake after rejecting default PQ ClientHello."),
    "default_kex_status": ("tls.defaultGroup + tls.maxVersion + probes.default.detail", "string", "Separated default handshake key-exchange negotiation state."),
    "supported_pq_status": ("tls.pqHybrid.*", "string", "Separated dedicated PQ probe capability independent of default negotiation."),
    "cert_auth_status": ("cert.keyAlgorithm + cert.keySize + cert.signatureAlgorithm", "string", "Separated certificate cryptographic authentication posture (classical vs PQ)."),
    "cert_validity_status": ("cert.valid + cert.validationError", "string", "Separated certificate-chain operational validity state independent of key exchange."),
}


def sha256_bytes(payload: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(payload).hexdigest()


def parse_timestamp(value: str) -> datetime:
    """Parse ISO-8601 timestamp string (supporting trailing Z)."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def truth(value: Any) -> bool:
    """Convert CSV/JSON boolean representations safely without NaN pitfalls."""
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, float) and math.isnan(value):
        return False
    return str(value).strip().lower() == "true"


def is_missing(value: Any) -> bool:
    """Return True if value is None, NaN, or blank string."""
    if value is None:
        return True
    if isinstance(value, float) and math.isnan(value):
        return True
    return str(value).strip() == ""


def get_path(value: dict[str, Any], dotted: str) -> Any:
    """Resolve dotted JSON path safely."""
    current: Any = value
    for part in dotted.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def csv_value(value: Any) -> Any:
    """Serialize list/dict JSON leaves deterministically for CSV cells."""
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return value


def sanitize_error_detail(error_code: str | None, detail: str | None) -> str:
    """Strip hostnames, IPv4/IPv6 addresses, and local runner ports from error.detail."""
    if is_missing(detail):
        return ""
    text = str(detail).strip()
    low = text.lower()
    if "non-public address" in low or "refused to scan" in low:
        return "ssrf_non_public_ip_refused"
    if low.startswith("dns lookup failed"):
        if "no such host" in low:
            return "dns_no_such_host"
        if "server misbehaving" in low:
            return "dns_server_misbehaving"
        if "i/o timeout" in low:
            return "dns_timeout"
        return "dns_lookup_other"
    if "context deadline exceeded" in low:
        return "context_deadline_exceeded"
    if low.startswith("dial tcp"):
        is_v6 = "[" in text and "]" in text
        suffix = "ipv6" if is_v6 else "ipv4"
        if "connection refused" in low or "actively refused" in low:
            return f"tcp_connection_refused_{suffix}"
        if "network is unreachable" in low:
            return f"tcp_network_unreachable_{suffix}"
        if "i/o timeout" in low:
            return f"tcp_io_timeout_{suffix}"
        return f"tcp_dial_other_{suffix}"
    if low.startswith("read tcp"):
        if "connection reset by peer" in low or "forcibly closed" in low:
            return "tcp_connection_reset_by_peer"
        if "i/o timeout" in low:
            return "tcp_read_timeout"
        return "tcp_read_other"
    if "remote error: tls: handshake failure" in low:
        return "tls_remote_handshake_failure"
    if "remote error: tls: unrecognized name" in low:
        return "tls_remote_unrecognized_name"
    if "tls" in low:
        return "tls_other_error"
    code_norm = str(error_code or "unknown").lower()
    return f"other_{code_norm}_error"


def sanitize_cert_validation_error(detail: str | None) -> str:
    """Generalize certificate validation error strings to prevent SAN/hostname leaks."""
    if is_missing(detail):
        return ""
    low = str(detail).lower()
    if "certificate is valid for" in low or "not valid for" in low or "doesn't match" in low:
        return "CERT_HOSTNAME_MISMATCH"
    if "expired" in low or "not yet valid" in low:
        return "CERT_EXPIRED_OR_NOT_YET_VALID"
    if "unknown authority" in low:
        return "CERT_UNTRUSTED_AUTHORITY"
    return "CERT_OTHER_VALIDATION_ERROR"


def sanitize_http_server(server: str | None) -> str:
    """Redact custom organization-identifying HTTP Server headers while keeping generic software."""
    if is_missing(server):
        return ""
    s = str(server).strip()
    if s in REDACT_HTTP_SERVERS:
        return "[redacted-custom-server]"
    return s


def compat_fallback_used(row: dict[str, Any] | Any) -> bool:
    """Return True if P1 required a classical compatibility handshake fallback."""
    detail = row.get("probe_default_detail")
    if is_missing(detail):
        return False
    return "compatibility handshake" in str(detail).lower()


def classify_cdn_status(row: dict[str, Any] | Any) -> str:
    """Classify CDN status explicitly preserving unknown_no_header_match, unknown_head_failed, and unreachable."""
    if not truth(row.get("reachable")):
        return "unreachable"
    cdn = row.get("http_cdn")
    if not is_missing(cdn):
        c = str(cdn).strip().lower()
        if c in KNOWN_CDNS:
            return c
    if truth(row.get("probe_head_ok")):
        return "unknown_no_header_match"
    return "unknown_head_failed"


def classify_default_kex(row: dict[str, Any] | Any) -> str:
    """Classify observed default TLS handshake key exchange separately from probes and certificates."""
    if not truth(row.get("reachable")):
        return "unreachable"
    if compat_fallback_used(row):
        return "classical_compat_fallback"
    group = "" if is_missing(row.get("tls_default_group")) else str(row.get("tls_default_group")).strip()
    version = "" if is_missing(row.get("tls_max_version")) else str(row.get("tls_max_version")).strip()
    if group in PQ_GROUPS:
        return "pq_hybrid_default"
    if version == "TLS1.3":
        return "classical_tls13_default"
    if version == "TLS1.2":
        return "classical_tls12_default"
    return "legacy_tls_default"


def classify_pq_support(row: dict[str, Any] | Any) -> str:
    """Classify dedicated PQ probe capabilities independent of default negotiation."""
    if not truth(row.get("reachable")):
        return "unreachable"
    x25519 = truth(row.get("tls_pq_x25519mlkem768"))
    alt = truth(row.get("tls_pq_secp256r1mlkem768")) or truth(row.get("tls_pq_secp384r1mlkem1024"))
    if x25519 and alt:
        return "x25519mlkem768_and_alt"
    if x25519:
        return "x25519mlkem768_only"
    if alt:
        return "alt_pq_only"
    return "no_pq_probe_supported"


def classify_cert_auth(row: dict[str, Any] | Any) -> str:
    """Classify certificate cryptographic authentication posture separately from key exchange and validity."""
    if not truth(row.get("reachable")):
        return "unreachable"
    alg = "" if is_missing(row.get("cert_key_algorithm")) else str(row.get("cert_key_algorithm")).strip()
    sig = "" if is_missing(row.get("cert_signature_algorithm")) else str(row.get("cert_signature_algorithm")).strip()
    chain_sigs = "" if is_missing(row.get("cert_chain_signature_algorithms")) else str(row.get("cert_chain_signature_algorithms"))
    flags = "" if is_missing(row.get("hygiene_flags")) else str(row.get("hygiene_flags"))

    if re.search(r"ML-DSA|SLH-DSA|Dilithium|SPHINCS|Falcon", f"{alg} {sig} {chain_sigs}", re.I):
        return "pqc_signature"
    key_size_val = row.get("cert_key_size")
    try:
        key_bits = float(key_size_val) if not is_missing(key_size_val) else 0.0
    except (TypeError, ValueError):
        key_bits = 0.0
    if "RSA_LT_2048" in flags or "SHA1_IN_CHAIN" in flags or (alg.upper() == "RSA" and 0 < key_bits < 2048):
        return "classical_weak_key_or_hash"
    if alg.upper() in {"ECDSA", "ED25519"}:
        return "classical_ecdsa_or_eddsa"
    if alg.upper() == "RSA":
        return "classical_rsa_ge2048"
    return "classical_other"


def classify_cert_validity(row: dict[str, Any] | Any) -> str:
    """Classify certificate-chain operational validity separately from key exchange and algorithm."""
    if not truth(row.get("reachable")):
        return "unreachable"
    if truth(row.get("cert_valid")):
        return "valid"
    err = "" if is_missing(row.get("cert_validation_error")) else str(row.get("cert_validation_error")).upper()
    norm = sanitize_cert_validation_error(err) if not err.startswith("CERT_") else err
    if norm == "CERT_HOSTNAME_MISMATCH":
        return "invalid_hostname_mismatch"
    if norm == "CERT_EXPIRED_OR_NOT_YET_VALID":
        return "invalid_expired"
    if norm == "CERT_UNTRUSTED_AUTHORITY":
        return "invalid_untrusted_authority"
    return "invalid_other"


def recompute_grade(row: dict[str, Any] | Any) -> str | None:
    """Recompute upstream Grade() from scanner/internal/grade/grade.go independently."""
    if not truth(row.get("reachable")):
        return None
    version = None if is_missing(row.get("tls_max_version")) else str(row.get("tls_max_version")).strip()
    valid = truth(row.get("cert_valid"))
    default_group = None if is_missing(row.get("tls_default_group")) else str(row.get("tls_default_group")).strip()
    default_pq = default_group in PQ_GROUPS
    pq_only = truth(row.get("tls_pq_x25519mlkem768"))
    pq_alt = truth(row.get("tls_pq_secp256r1mlkem768")) or truth(row.get("tls_pq_secp384r1mlkem1024"))
    legacy = truth(row.get("tls_legacy_enabled"))
    tls13 = truth(row.get("probe_tls13_ok")) or version == "TLS1.3"
    if not valid or version in {"TLS1.0", "TLS1.1"}:
        return "F"
    if pq_only and default_pq:
        return "A" if legacy else "A+"
    if pq_only or pq_alt:
        return "B"
    if tls13:
        return "C"
    return "D"


def compute_hndl_from_params(
    grade: str | None,
    sector: str,
    shelf_life_years: float,
    sector_weights: dict[str, float] | None = None,
    exposure_map: dict[str | None, float] | None = None,
    alpha: float = 0.6,
    shelf_cap_years: float = 25.0,
) -> int:
    """Generalized HNDL formula matching grade.HNDLRisk under default arguments.

    Note: Go's math.Round rounds half away from zero for positive values; here all
    values are non-negative, so math.floor(val + 0.5) matches Go's math.Round exactly.
    """
    weights = sector_weights if sector_weights is not None else SECTOR_WEIGHTS
    if exposure_map is None:
        exposure = 0.0 if grade in {None, "A", "A+"} else (0.3 if grade == "B" else 1.0)
    else:
        exposure = float(exposure_map.get(grade, 0.0))
    shelf = max(0.0, min(1.0, float(shelf_life_years) / float(shelf_cap_years)))
    w = float(weights.get(str(sector), weights.get("other", 0.5)))
    raw_val = 100.0 * exposure * (alpha * shelf + (1.0 - alpha) * w)
    return math.floor(raw_val + 0.5)


def recompute_hndl(row: dict[str, Any] | Any) -> int:
    """Recompute upstream HNDLRisk() from scanner/internal/grade/grade.go."""
    grade = recompute_grade(row)
    sector = str(row.get("sector", "other"))
    raw_shelf = row.get("shelf_life_years")
    shelf_val = float(raw_shelf) if not is_missing(raw_shelf) else float(SECTOR_DEFAULTS.get(sector, 10))
    return compute_hndl_from_params(grade=grade, sector=sector, shelf_life_years=shelf_val)


def flatten_observation(
    scan: dict[str, Any],
    row: dict[str, Any],
    manifest_row: dict[str, Any],
    sanitize: bool = True,
) -> dict[str, Any]:
    """Flatten a raw site scan record into a pseudonymous, optionally sanitized CSV row."""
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
        "scan_code_sha256": manifest_row.get("scan_code_sha256", ""),
        "scanner_version": scan["scannerVersion"],
        "go_version": scan["goVersion"],
        "website_id": "site_" + hashlib.sha256(host.encode("utf-8")).hexdigest(),
    }
    for column, source_path in SOURCE_COLUMNS.items():
        result[column] = csv_value(get_path(row, source_path))

    if sanitize:
        result["error_detail"] = sanitize_error_detail(result.get("error_code"), result.get("error_detail"))
        result["cert_validation_error"] = sanitize_cert_validation_error(result.get("cert_validation_error"))
        result["http_server"] = sanitize_http_server(result.get("http_server"))

    result["http_cdn_status"] = classify_cdn_status(result)
    result["compat_fallback_used"] = compat_fallback_used(result)
    result["default_kex_status"] = classify_default_kex(result)
    result["supported_pq_status"] = classify_pq_support(result)
    result["cert_auth_status"] = classify_cert_auth(result)
    result["cert_validity_status"] = classify_cert_validity(result)
    return result


def scan_json_files() -> list[Path]:
    """Return sorted dated raw JSON snapshot paths (excluding latest.json alias)."""
    return sorted(p for p in RAW.glob("*.json") if p.name != "latest.json")
