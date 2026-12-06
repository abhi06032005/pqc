"""Create aggregate summaries, audit reports, and exploratory figures."""
from __future__ import annotations

import json
import math

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import numpy as np
import pandas as pd
from scipy.stats import binomtest

from scripts.common import MASTER_PATH, PROCESSED, RAW, REPORTS, RESULTS, SOURCE_COLUMNS

GRADES = ["A+", "A", "B", "C", "D", "F"]
PQ_GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}
SECTOR_WEIGHTS = {"government": 1.0, "healthcare": 1.0, "banking": .9, "insurance": .8,
                  "stock_broking": .8, "payments": .8, "telecom": .6, "education": .5,
                  "ecommerce": .4, "media": .2, "other": .5}

def truth(value: object) -> bool:
    if value is None or pd.isna(value):
        return False
    return str(value).lower() == "true"

def expected_grade(row: pd.Series) -> str | None:
    if not truth(row["reachable"]):
        return None
    version = row.get("tls_max_version")
    valid = truth(row.get("cert_valid"))
    default_pq = row.get("tls_default_group") in PQ_GROUPS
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

def expected_hndl(row: pd.Series) -> int:
    grade = expected_grade(row)
    exposure = 0.0 if grade in {None, "A", "A+"} else (.3 if grade == "B" else 1.0)
    shelf_value = pd.to_numeric(pd.Series([row.get("shelf_life_years")]), errors="coerce").iloc[0]
    shelf = max(0.0, min(1.0, float(shelf_value) / 25.0)) if pd.notna(shelf_value) else 0.0
    weight = SECTOR_WEIGHTS.get(str(row.get("sector")), SECTOR_WEIGHTS["other"])
    return math.floor(100 * exposure * (.6 * shelf + .4 * weight) + .5)

def json_type(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__

def source_type_map() -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    def record(path: str, value: object) -> None:
        found.setdefault(path, set()).add(json_type(value))
    for path in sorted(RAW.glob("*.json")):
        if path.name == "latest.json":
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        for key in ("scannedAt", "scannerVersion", "goVersion"):
            record(key, data.get(key))
        for row in data["results"]:
            def walk(obj: object, prefix: str = "") -> None:
                if isinstance(obj, dict):
                    for key, value in obj.items():
                        walk(value, f"{prefix}.{key}" if prefix else key)
                else:
                    record(prefix, obj)
            walk(row)
    return found

def source_paths() -> list[str]:
    return sorted(source_type_map())

def field_dictionary() -> pd.DataFrame:
    reverse = {path: column for column, path in SOURCE_COLUMNS.items()}
    descriptions = {
        "org": "Source organization label; retained in raw JSON only.",
        "host": "Source hostname; used to create website_id and omitted from processed CSV.",
        "sector": "Source industry sector classification.",
        "subsector": "Source subsector classification when supplied.",
        "verified": "Source flag for target ownership verification.",
        "shelfLifeYears": "Assumed data secrecy lifetime in years from target metadata.",
        "reachable": "Whether at least one handshake produced a usable TLS result.",
        "error.code": "Classified failure reason for an unreachable site, when available.",
        "error.detail": "Failure detail for an unreachable site, when available.",
        "grade": "Source quantum key-exchange grade; null when unreachable.",
        "hndlRisk": "Source 0–100 HNDL prioritization score; unreachable rows encode zero.",
        "hygieneFlags": "Source list of classical TLS/certificate hygiene flags.",
        "tls.maxVersion": "Highest TLS version observed for the selected handshake.",
        "tls.legacyEnabled": "Whether the legacy TLS probe succeeded.",
        "tls.cipherSuite": "Cipher suite observed in the selected handshake.",
        "tls.alpn": "Application protocol negotiated in the selected handshake.",
        "http.cdn": "Heuristic CDN label from response headers; null means no detected label.",
        "http.server": "HTTP Server response header, when present.",
        "http.hsts": "Whether the HTTPS HEAD response included HSTS.",
        "cert.keySize": "Leaf certificate public-key size as reported by the scanner.",
        "cert.curve": "Leaf certificate public-key curve, when applicable.",
        "cert.issuer": "Leaf certificate issuer name.",
        "cert.notAfter": "Leaf certificate expiration timestamp.",
        "cert.valid": "Whether the scanner validated the certificate chain and hostname.",
        "cert.validationError": "Certificate validation failure detail, when present.",
        "cert.keyAlgorithm": "Leaf certificate public-key algorithm.",
        "cert.signatureAlgorithm": "Leaf certificate signature algorithm.",
        "cert.chainSignatureAlgorithms": "Signature algorithms reported for the certificate chain.",
        "tls.defaultGroup": "Key-exchange group observed in the selected/default handshake result.",
        "tls.pqHybrid.x25519mlkem768": "Whether the X25519+ML-KEM-768 probe succeeded.",
        "tls.pqHybrid.secp256r1mlkem768": "Whether the alternative P-256+ML-KEM-768 probe succeeded.",
        "tls.pqHybrid.secp384r1mlkem1024": "Whether the alternative P-384+ML-KEM-1024 probe succeeded.",
        "probes.default.ok": "Whether the default TLS probe succeeded.",
        "probes.default.detail": "Default TLS probe detail, when present.",
        "probes.pqOnly.ok": "Raw result of the X25519MLKEM768-only probe.",
        "probes.pqOnly.detail": "X25519MLKEM768-only probe detail, when present.",
        "probes.pqAlt.ok": "Raw result of the alternative-hybrid probe.",
        "probes.pqAlt.detail": "Alternative-hybrid probe detail, when present.",
        "probes.tls13.ok": "Whether the TLS 1.3-only probe succeeded.",
        "probes.tls13.detail": "TLS 1.3-only probe detail, when present.",
        "probes.legacy.ok": "Whether the TLS 1.0/1.1 probe succeeded.",
        "probes.legacy.detail": "Legacy TLS probe detail, when present.",
        "probes.head.ok": "Whether the HTTPS HEAD request succeeded.",
        "probes.head.detail": "HTTPS HEAD request detail, when present.",
    }
    observed_types = source_type_map()
    rows = []
    for path in source_paths():
        if path in {"scannedAt", "scannerVersion", "goVersion"}:
            column = {"scannedAt": "measurement_timestamp", "scannerVersion": "scanner_version", "goVersion": "go_version"}[path]
            meaning = {"scannedAt": "Source measurement timestamp.", "scannerVersion": "Scanner version.", "goVersion": "Go toolchain version."}[path]
        else:
            column = reverse.get(path, "(raw JSON field)")
            meaning = descriptions.get(path, f"Source field {path}; see upstream schema and documentation.")
        rows.append({"column_or_source_path": column, "source_json_path": path, "type": "|".join(sorted(observed_types[path])),
                     "meaning": meaning, "derivation": "Copied from source JSON; no scoring or imputation."})
    derived = [
        ("measurement_date", "scannedAt", "date", "UTC date component of scannedAt.", "Derived from source timestamp."),
        ("snapshot_label_date", "source filename", "date", "Date label embedded in data/scans filename.", "Copied from manifest source path."),
        ("source_snapshot_id", "source filename", "string", "Dated source snapshot identifier.", "Copied from source filename."),
        ("source_commit", "Git history", "SHA", "Commit that added or modified the dated snapshot.", "Copied from Git history."),
        ("source_sha256", "raw bytes", "SHA-256", "Checksum of the exact preserved source JSON.", "Calculated over preserved bytes."),
        ("grading_code_sha256", "scanner/internal/grade/grade.go", "SHA-256", "Scoring source checksum at the snapshot commit.", "Calculated over Git blob."),
        ("website_id", "host", "string", "Stable full SHA-256 pseudonym for longitudinal joins.", "Derived from hostname; source hostname omitted."),
    ]
    for row in derived:
        rows.append(dict(zip(["column_or_source_path", "source_json_path", "type", "meaning", "derivation"], row)))
    for column, path in SOURCE_COLUMNS.items():
        if not any(r["column_or_source_path"] == column for r in rows):
            rows.append({"column_or_source_path": column, "source_json_path": path, "type": "source JSON type",
                         "meaning": descriptions.get(path, f"Source field {path}."),
                         "derivation": "Copied without imputation; missing stays blank."})
    return pd.DataFrame(rows).drop_duplicates(subset=["column_or_source_path", "source_json_path"])

def make_summaries(df: pd.DataFrame):
    df = df.copy()
    df["_reachable"] = df["reachable"].map(truth)
    df["_default_pq"] = df["tls_default_group"].isin(PQ_GROUPS)
    df["_compatibility_fallback"] = df["probe_default_detail"].fillna("").astype(str).str.contains("compatibility handshake", case=False)
    df["_any_pq_support"] = (df["tls_pq_x25519mlkem768"].map(truth)
        | df["tls_pq_secp256r1mlkem768"].map(truth) | df["tls_pq_secp384r1mlkem1024"].map(truth))
    df["_expected_grade"] = df.apply(expected_grade, axis=1)
    df["_expected_risk"] = df.apply(expected_hndl, axis=1)
    sectors = sorted(df["sector"].dropna().unique().tolist())
    snapshots = []
    for snapshot_id, group in df.groupby("source_snapshot_id", sort=False):
        reachable = group[group["_reachable"]]
        unreachable_risk = pd.to_numeric(group.loc[~group["_reachable"], "hndl_risk"], errors="coerce")
        row: dict[str, object] = {
            "source_snapshot_id": snapshot_id,
            "measurement_timestamp": group["measurement_timestamp"].iloc[0],
            "measurement_date_utc": group["measurement_date"].iloc[0],
            "scanner_version": group["scanner_version"].iloc[0],
            "go_version": group["go_version"].iloc[0],
            "source_commit": group["source_commit"].iloc[0],
            "grading_code_sha256": group["grading_code_sha256"].iloc[0],
            "observations": len(group), "unique_websites": group["website_id"].nunique(),
            "reachable": len(reachable), "unreachable": len(group) - len(reachable),
            "grade_null": int(group["grade"].isna().sum()),
            "hndl_zero_unreachable": int(unreachable_risk.eq(0).sum()),
            "reachable_default_pq": int(reachable["_default_pq"].sum()),
            "reachable_any_pq_supported": int(reachable["_any_pq_support"].sum()),
            "reachable_support_without_default": int((reachable["_any_pq_support"] & ~reachable["_default_pq"]).sum()),
            "reachable_default_without_probe_support": int((reachable["_default_pq"] & ~reachable["_any_pq_support"]).sum()),
            "reachable_compatibility_fallback": int(reachable["_compatibility_fallback"].sum()),
            "reachable_default_pq_invalid_certificate": int((reachable["_default_pq"] & ~reachable["cert_valid"].map(truth)).sum()),
            "reachable_classical_cert_with_default_pq": int((reachable["_default_pq"] & ~reachable["cert_key_algorithm"].astype(str).str.contains("ML-DSA|Dilithium", case=False, regex=True)).sum()),
            "reachable_mean_hndl_risk": round(pd.to_numeric(reachable["hndl_risk"], errors="coerce").mean(), 3) if len(reachable) else np.nan,
            "grade_mismatches_vs_source_code": int((group["grade"].fillna("<null>") != group["_expected_grade"].fillna("<null>")).sum()),
            "hndl_mismatches_vs_source_code": int((pd.to_numeric(group["hndl_risk"], errors="coerce") != group["_expected_risk"]).sum()),
        }
        for grade in GRADES:
            row[f"grade_{grade.replace('+', '_plus')}"] = int((reachable["grade"] == grade).sum())
        for sector in sectors:
            row[f"sector_{sector}_n"] = int((group["sector"] == sector).sum())
        snapshots.append(row)
    snapshot_summary = pd.DataFrame(snapshots).sort_values(["measurement_timestamp", "source_snapshot_id"]).reset_index(drop=True)
    roster_rows = []
    ordered_ids = snapshot_summary["source_snapshot_id"].tolist()
    roster_sets = {sid: set(df.loc[df["source_snapshot_id"] == sid, "website_id"]) for sid in ordered_ids}
    for index, sid in enumerate(ordered_ids):
        if index == 0:
            roster_rows.append({"retained_vs_previous": np.nan, "new_vs_previous": np.nan, "dropped_vs_previous": np.nan})
            continue
        previous = roster_sets[ordered_ids[index - 1]]
        current = roster_sets[sid]
        roster_rows.append({"retained_vs_previous": len(current & previous),
                            "new_vs_previous": len(current - previous),
                            "dropped_vs_previous": len(previous - current)})
    snapshot_summary = pd.concat([snapshot_summary, pd.DataFrame(roster_rows)], axis=1)

    missing_rows = []
    for col in df.columns:
        if col.startswith("_"):
            continue
        series = df[col]
        missing = int(series.isna().sum() + series.astype("string").str.strip().eq("").fillna(False).sum())
        missing_rows.append({"field": col, "observations": len(df), "missing_values": missing,
                             "missing_percent": round(100 * missing / len(df), 3) if len(df) else 0.0})
    missing_report = pd.DataFrame(missing_rows).sort_values(["missing_values", "field"], ascending=[False, True])

    latest_id = snapshot_summary.iloc[-1]["source_snapshot_id"]
    latest = df[df["source_snapshot_id"] == latest_id]
    sector_summary = latest.groupby("sector", dropna=False).agg(
        observations=("website_id", "size"), unique_websites=("website_id", "nunique"),
        reachable=("_reachable", "sum"), default_pq=("_default_pq", "sum")).reset_index()
    sector_summary["default_pq_percent_reachable"] = np.where(
        sector_summary["reachable"] > 0, (100 * sector_summary["default_pq"] / sector_summary["reachable"]).round(3), np.nan)
    sector_summary.sort_values("observations", ascending=False, inplace=True)

    first_id = snapshot_summary.iloc[0]["source_snapshot_id"]
    stable_baseline_id = snapshot_summary.iloc[1]["source_snapshot_id"] if len(snapshot_summary) > 1 else first_id
    first = df[df["source_snapshot_id"] == stable_baseline_id].set_index("website_id")
    last = latest.set_index("website_id")
    matched = first.index.intersection(last.index)
    paired = pd.DataFrame({"first_reachable": first.loc[matched, "_reachable"], "last_reachable": last.loc[matched, "_reachable"],
                           "first_pq": first.loc[matched, "_default_pq"], "last_pq": last.loc[matched, "_default_pq"]})
    both = paired[paired["first_reachable"] & paired["last_reachable"]]
    pq_up = int((~both["first_pq"] & both["last_pq"]).sum())
    pq_down = int((both["first_pq"] & ~both["last_pq"]).sum())
    discordant = pq_up + pq_down
    pvalue = float(binomtest(max(pq_up, pq_down), discordant, .5, alternative="two-sided").pvalue) if discordant else 1.0
    first_set = roster_sets[ordered_ids[0]]
    second_set = roster_sets[stable_baseline_id]
    later_roster_stable = all(roster_sets[sid] == second_set for sid in ordered_ids[1:])
    latest_reachable_zero = int((latest["_reachable"] & pd.to_numeric(latest["hndl_risk"], errors="coerce").eq(0)).sum())
    metrics = {
        "observations": len(df), "unique_websites": int(df["website_id"].nunique()),
        "snapshots": int(df["source_snapshot_id"].nunique()), "sectors": int(df["sector"].nunique()),
        "source_leaf_fields": len(source_paths()), "unreachable_observations": int((~df["_reachable"]).sum()),
        "duplicates_within_snapshot": int(df.duplicated(["source_snapshot_id", "website_id"], keep=False).sum()),
        "first_to_second_retained": len(first_set & second_set),
        "first_to_second_dropped": len(first_set - second_set),
        "first_to_second_added": len(second_set - first_set),
        "later_roster_stable": later_roster_stable,
        "sector_changes": int((df.groupby("website_id")["sector"].nunique() > 1).sum()),
        "subsector_changes": int((df.groupby("website_id")["subsector"].nunique(dropna=True) > 1).sum()),
        "grade_mismatches": int((df["grade"].fillna("<null>") != df["_expected_grade"].fillna("<null>")).sum()),
        "hndl_mismatches": int((pd.to_numeric(df["hndl_risk"], errors="coerce") != df["_expected_risk"]).sum()),
        "unreachable_zero_hndl": int(((~df["_reachable"]) & pd.to_numeric(df["hndl_risk"], errors="coerce").eq(0)).sum()),
        "reachable_zero_hndl": int((df["_reachable"] & pd.to_numeric(df["hndl_risk"], errors="coerce").eq(0)).sum()),
        "latest_reachable_zero_hndl": latest_reachable_zero,
        "latest_snapshot_id": latest_id,
        "latest_default_pq_pct_reachable": float(100 * latest["_default_pq"].sum() / max(1, latest["_reachable"].sum())),
        "latest_any_support_pct_reachable": float(100 * (latest["_any_pq_support"] & latest["_reachable"]).sum() / max(1, latest["_reachable"].sum())),
        "latest_support_without_default": int((latest["_any_pq_support"] & ~latest["_default_pq"] & latest["_reachable"]).sum()),
        "latest_default_without_probe_support": int((latest["_default_pq"] & ~latest["_any_pq_support"] & latest["_reachable"]).sum()),
        "compatibility_fallback_observations": int(df["_compatibility_fallback"].sum()),
        "latest_compatibility_fallback": int((latest["_compatibility_fallback"] & latest["_reachable"]).sum()),
        "max_support_without_default": int(snapshot_summary["reachable_support_without_default"].max()),
        "max_default_without_probe_support": int(snapshot_summary["reachable_default_without_probe_support"].max()),
        "support_without_default_snapshot_count": int((snapshot_summary["reachable_support_without_default"] > 0).sum()),
        "default_without_probe_support_snapshot_count": int((snapshot_summary["reachable_default_without_probe_support"] > 0).sum()),
        "latest_default_pq_invalid_certificate": int((latest["_default_pq"] & latest["_reachable"] & ~latest["cert_valid"].map(truth)).sum()),
        "latest_classical_cert_with_default_pq": int((latest["_default_pq"] & latest["_reachable"] & ~latest["cert_key_algorithm"].astype(str).str.contains("ML-DSA|Dilithium", case=False, regex=True)).sum()),
        "latest_unclassified_cdn_pct_reachable": float(100 * latest.loc[latest["_reachable"], "http_cdn"].isna().mean()),
        "paired_reference_snapshot": stable_baseline_id,
        "matched_stable_baseline_latest": len(matched), "matched_both_reachable": len(both),
        "paired_pq_up": pq_up, "paired_pq_down": pq_down, "paired_pq_discordant": discordant,
        "paired_binomial_pvalue": pvalue,
    }
    return snapshot_summary, missing_report, sector_summary, metrics

def write_reports(df: pd.DataFrame, snapshots: pd.DataFrame, missing: pd.DataFrame,
                  sectors: pd.DataFrame, metrics: dict[str, object]) -> None:
    dates = snapshots["measurement_timestamp"].tolist()
    span_days = (pd.to_datetime(dates[-1], utc=True) - pd.to_datetime(dates[0], utc=True)).days
    unreachable_pct = 100 * int(metrics["unreachable_observations"]) / int(metrics["observations"])
    latest = snapshots.iloc[-1]
    manifest = pd.read_csv(PROCESSED / "source_manifest.csv", dtype=str)
    code_hash_count = manifest[manifest["record_type"] == "dated_snapshot"]["grading_code_sha256"].nunique()
    manifest = pd.read_csv(PROCESSED / "source_manifest.csv", dtype=str)
    dated_manifest = manifest[manifest["record_type"] == "dated_snapshot"]
    latest_commit = dated_manifest.sort_values("measurement_timestamp").iloc[-1]["commit_sha"]
    source_base = f"https://github.com/JyotirmoyLaha/Q-Day-India/blob/{latest_commit}"
    audit = f"""# Data audit

## Scope and provenance

This audit covers the public [Q-Day India repository](https://github.com/JyotirmoyLaha/Q-Day-India) website TLS measurement dataset. It preserves dated JSON files from their historical Git commits and the latest.json alias under data/raw; checksums and commit provenance are in source_manifest.csv. No scanner or live website probe was run. The upstream source code is [MIT licensed]({source_base}/LICENSE); the README states that files under data/ are licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Method references at the latest measurement commit: [README and grade description]({source_base}/README.md), [scan JSON schema]({source_base}/schemas/scan.schema.json), [grading and HNDL implementation]({source_base}/scanner/internal/grade/grade.go), [scanner probe assembly]({source_base}/scanner/internal/scan/scan.go), and [measurement/scoring specification]({source_base}/PROJECT_SPEC.md#54-grading).

## Dataset size

- Dated snapshots: **{metrics['snapshots']}**; timestamps run from {dates[0]} to {dates[-1]} ({span_days} days).
- Website observations: **{metrics['observations']:,}**; unique pseudonymous website IDs: **{metrics['unique_websites']:,}**; source sectors: **{metrics['sectors']}**.
- Source JSON leaf fields observed: **{metrics['source_leaf_fields']}** (see data_dictionary.csv).
- Unreachable observations: **{metrics['unreachable_observations']:,} / {metrics['observations']:,} ({unreachable_pct:.2f}%)**. These are failed/missing TLS measurements, not zero-risk outcomes.
- Duplicate website rows within a snapshot: **{metrics['duplicates_within_snapshot']}**; websites whose sector changed across observations: **{metrics['sector_changes']}**; whose non-null subsector changed: **{metrics['subsector_changes']}**.

## Validation and scoring audit

All preserved dated snapshots were validated against the upstream scan schema; duplicate hosts and grade/reachability contradictions were checked. Recomputed source grades disagree in **{metrics['grade_mismatches']}** observations and recomputed HNDL scores disagree in **{metrics['hndl_mismatches']}**. The upstream grading implementation SHA-256 was consistent across **{code_hash_count}** distinct version(s) in the measurement commits. Recorded scanner version(s): {', '.join(sorted(df['scanner_version'].dropna().unique().tolist()))}.

The source labels the headline grade as **key-exchange-only**. Its implementation also uses certificate-chain validity as a fail gate, while certificate quantum resistance does not enter the score. The schema records TLS version, selected/default key-exchange group, three hybrid support flags, individual probe outcomes, certificate key/signature algorithms, CDN label, HTTP server header, HSTS, and failure reasons. It does not encode an explicit per-record sensitivity class or independently validated data-retention lifetime; the stored shelfLifeYears and sector weights are assumptions used by the HNDL function. TLS measurements describe the public endpoint/edge and do not establish origin or internal-link posture.

The source code maps an ungraded/null grade to HNDL exposure 0, so failed observations also store hndlRisk: 0. Across the study there are **{metrics['unreachable_zero_hndl']}** such failed rows; in the latest snapshot {int(latest['hndl_zero_unreachable'])} unreachable rows have zero HNDL score. Separately, {metrics['reachable_zero_hndl']} reachable rows across all snapshots ({metrics['latest_reachable_zero_hndl']} in the latest) also score zero, consistent with A/A+ exposure. The source schema preserves reachable=false and grade=null, so zero must never be read as evidence that a failed site is safe. Analyses here mask unreachable rows.

## Latest snapshot (aggregate only)

- Reachable: {int(latest['reachable'])} / {int(latest['observations'])}; default hybrid observed: {int(latest['reachable_default_pq'])} / {int(latest['reachable'])} reachable ({100*int(latest['reachable_default_pq'])/max(1,int(latest['reachable'])):.2f}%).
- Any dedicated hybrid support probe succeeded: {int(latest['reachable_any_pq_supported'])} / {int(latest['reachable'])} reachable.
- Of reachable records, {int(latest['reachable_support_without_default'])} support a probed hybrid without a hybrid selected in the default handshake.
- Across snapshots, support-without-default appeared in {metrics['support_without_default_snapshot_count']} snapshots (maximum {metrics['max_support_without_default']} reachable records in one snapshot); default-hybrid-without-a-successful-dedicated-support-probe appeared in {metrics['default_without_probe_support_snapshot_count']} snapshots (maximum {metrics['max_default_without_probe_support']}).
- The Go scanner records a compatibility fallback as probe_default.ok=true and appends a detail saying the server rejected the default ClientHello. That annotation appears in {metrics['compatibility_fallback_observations']} reachable observations across the series ({metrics['latest_compatibility_fallback']} in the latest); read the detail rather than treating the boolean alone as a normal default-handshake result.
- The grade implementation also requires a valid certificate chain for any passing grade. In the latest snapshot, {int(latest['reachable_default_pq'])} reachable records negotiated a hybrid by default; {int(latest['grade_A_plus']) + int(latest['grade_A'])} received A/A+, and {metrics['latest_default_pq_invalid_certificate']} hybrid-default records had invalid certificate chains and grade F. Interpret this headline as a key-exchange score with a certificate-validity gate.
- HNDL values are the source formula output; they are not empirically calibrated estimates of an organization's data risk.

## Limitations

The evidence covers a target list, one public TLS endpoint per hostname, eight snapshots over {span_days} days, and one recorded Go scanner version. The initial two snapshots have roster differences: {metrics['first_to_second_dropped']} initial sites disappear and {metrics['first_to_second_added']} enter; the roster is unchanged across later snapshots ({metrics['later_roster_stable']}). Repeated rows for one website are dependent; temporal comparisons therefore use the stable roster beginning with {metrics['paired_reference_snapshot']}, and still require site-level methods. Sector counts are imbalanced, reachability varies, CDN labels are heuristic response-header classifications and can be null, and traffic may terminate at a CDN rather than the origin. No academic novelty claim is made; a literature review is outside Phase 1.
"""
    (REPORTS / "data_audit.md").write_text(audit, encoding="utf-8")

    sector_low, sector_high = int(sectors["observations"].min()), int(sectors["observations"].max())
    gaps = f"""# Potential research gaps supported by the available data

This list identifies testable measurement questions. It does not assert academic novelty. Reports and figures aggregate across websites; they contain no institution-specific weakness roster.

## 1. How stable are readiness measurements for the same website across scans?

The dataset has {metrics['snapshots']} snapshots, {metrics['unique_websites']} pseudonymous websites and {metrics['observations']:,} website-snapshot observations over {span_days} days. The first transition drops {metrics['first_to_second_dropped']} initial sites and adds {metrics['first_to_second_added']}; the later roster stays fixed at {int(snapshots.iloc[-1]['unique_websites'])}. Comparing the stable second-snapshot roster with the latest gives {metrics['matched_stable_baseline_latest']} matched sites, of which {metrics['matched_both_reachable']} were reachable at both endpoints. Among those, default-PQ changes were {metrics['paired_pq_up']} upward and {metrics['paired_pq_down']} downward; the exact paired binomial p-value is {metrics['paired_binomial_pvalue']:.4g} (exploratory only, with clustered infrastructure and a short window). A defensible analysis should model site-level repeated measures and treat scan failures separately.

## 2. How often does capability exceed default negotiation, and does that vary by sector or edge classification?

The source includes the default handshake group plus separate X25519MLKEM768 and alternative-hybrid probes. In the latest snapshot, {metrics['latest_support_without_default']} reachable records pass at least one hybrid support probe without a hybrid selected in the observed default handshake. Across earlier snapshots that count reaches {metrics['max_support_without_default']}; the reverse difference, a default hybrid without a successful dedicated support probe, reaches {metrics['max_default_without_probe_support']}. {metrics['compatibility_fallback_observations']} records in the series use the scanner's compatibility fallback, which is marked in probe detail although the boolean default outcome is true. This permits a direct comparison of probe support and default negotiation only when the fallback annotation is handled. Latest sector counts range from {sector_low} to {sector_high}; CDN detection is inferred from response headers and {metrics['latest_unclassified_cdn_pct_reachable']:.1f}% of reachable latest records have a null CDN label, so CDN-stratified findings require an explicit unknown class and cautious interpretation.

## 3. How sensitive are readiness conclusions to score design and missingness?

The source describes its headline grade as key-exchange-only, while its grading rule also uses certificate-chain validity as a fail gate. The latest snapshot has {int(snapshots.iloc[-1]['reachable_default_pq'])} default-hybrid observations, but {int(snapshots.iloc[-1]['grade_A_plus']) + int(snapshots.iloc[-1]['grade_A'])} A/A+ grades; {metrics['latest_default_pq_invalid_certificate']} default-hybrid records have invalid certificates and grade F. Certificate signature algorithms remain classical per the project's WebPKI documentation and are not scored for quantum resistance. The HNDL score combines an exposure category with assumed shelf life and a hard-coded sector weight; no observed confidentiality class or record-level sensitivity validation is supplied. The data supports sensitivity analyses of rankings, alternate treatment of failures, and score-component contributions, but cannot establish criterion validity against actual organizational data sensitivity.

## Verified interpretation issues (not unsupported flaw claims)

- **Failed observations and zero risk:** the Go scoring function deliberately returns zero exposure for an ungraded grade. The JSON schema simultaneously requires unreachable records to have a null grade and an error object. Thus zero is a coding convention; treating it as an observed zero-risk measurement would be a downstream analysis error.
- **Certificates:** the README says certificate algorithms are classical and do not affect the grade; the implementation still uses certificate-chain validity as a fail gate. Certificate signature algorithms are available for a separate authentication-readiness analysis, but the score is not a full-stack PQC readiness score.
- **Sector assumptions:** sector weights and default shelf lives are explicit constants in the source. They are suitable for sensitivity analysis, not empirically observed individual data properties.
- **CDN/hosting:** CDN values come from response-header heuristics, include other and null, and reflect the public edge. The dataset does not provide verified origin hosting or origin TLS measurements.
- **Classification and sampling:** sector/subsector stability and per-sector denominators are directly testable; current snapshots contain a bounded, non-probability target list with uneven sector counts.

## Three strongest testable research questions

1. **Within-site measurement reliability:** How stable are reachability, negotiated group and grade across repeated snapshots after separating observed transitions from failed probes and the first-snapshot roster revision?
2. **Capability-to-deployment gap:** How often do dedicated PQ probes succeed while default negotiation stays classical, and how does that gap vary across the eight snapshots, sectors and observed CDN categories?
3. **Score robustness:** How much do readiness/HNDL rankings and aggregate conclusions change under plausible shelf-life/sector-weight choices, explicit certificate-authentication dimensions, and alternate treatments of unreachable observations? How does the invalid-certificate grade rule change headline adoption relative to observed default PQ negotiation?

These questions are measurable with fields already present, subject to the short observation window, target-list selection, dependence across sites and lack of an external ground-truth sensitivity measure.
"""
    (REPORTS / "potential_research_gaps.md").write_text(gaps, encoding="utf-8")

def write_outputs() -> dict[str, object]:
    RESULTS.mkdir(parents=True, exist_ok=True)
    REPORTS.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(MASTER_PATH, keep_default_na=True, low_memory=False)
    snapshot_summary, missing_report, sector_summary, metrics = make_summaries(df)
    snapshot_summary.to_csv(RESULTS / "snapshot_summary.csv", index=False)
    missing_report.to_csv(RESULTS / "missing_data_report.csv", index=False)
    sector_summary.to_csv(RESULTS / "latest_sector_summary.csv", index=False)
    field_dictionary().to_csv(RESULTS / "data_dictionary.csv", index=False)
    (RESULTS / "exploratory_statistics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    unreachable = df[~df["reachable"].map(truth)]
    reason_counts = unreachable["error_code"].fillna("not_recorded").value_counts(dropna=False).rename_axis("error_code").reset_index(name="observations")
    reason_counts["percent_of_unreachable"] = (100 * reason_counts["observations"] / max(1, len(unreachable))).round(3)
    reason_counts.to_csv(RESULTS / "failed_measurement_reasons.csv", index=False)

    # Aggregate figure 1: default negotiation vs. any successful dedicated hybrid probe.
    plot = snapshot_summary.copy()
    plot["default_pct"] = 100 * plot["reachable_default_pq"] / plot["reachable"].replace(0, np.nan)
    plot["support_pct"] = 100 * plot["reachable_any_pq_supported"] / plot["reachable"].replace(0, np.nan)
    fig, ax = plt.subplots(figsize=(9, 4.8))
    plot_dates = pd.to_datetime(plot["measurement_timestamp"], utc=True)
    ax.plot(plot_dates, plot["default_pct"], marker="o", label="Hybrid selected in default handshake")
    ax.plot(plot_dates, plot["support_pct"], marker="o", label="Hybrid supported by a dedicated probe")
    ax.set_xlim(plot_dates.min(), plot_dates.max())
    ax.set_ylabel("Reachable observations (%)")
    ax.set_xlabel("Measurement timestamp (UTC)")
    ax.set_title("Observed PQ key exchange: default negotiation and probe support")
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%d %b", tz=mdates.UTC))
    ax.tick_params(axis="x", rotation=30); ax.set_ylim(bottom=0); ax.grid(axis="y", alpha=.25)
    ax.legend(frameon=False); fig.tight_layout()
    fig.savefig(RESULTS / "pqc_adoption_trend.png", dpi=180); plt.close(fig)

    # Aggregate figure 2: grades among reachable records in the latest dated snapshot.
    latest_id = snapshot_summary.iloc[-1]["source_snapshot_id"]
    latest = df[df["source_snapshot_id"] == latest_id].copy()
    latest["_reachable"] = latest["reachable"].map(truth)
    reachable = latest[latest["_reachable"]]
    counts = reachable["grade"].value_counts().reindex(GRADES, fill_value=0)
    fig, ax = plt.subplots(figsize=(8, 4.6))
    ax.bar(counts.index, counts.values, color=["#277da1", "#43aa8b", "#90be6d", "#f9c74f", "#f9844a", "#d1495b"])
    ax.set_title("Latest snapshot grade distribution (reachable records)")
    ax.set_ylabel("Website observations"); ax.set_xlabel("Source quantum key-exchange grade")
    ax.grid(axis="y", alpha=.25); fig.tight_layout()
    fig.savefig(RESULTS / "latest_grade_distribution.png", dpi=180); plt.close(fig)

    # Aggregate figure 3: latest sector counts.
    fig, ax = plt.subplots(figsize=(9, 5.2))
    ordered = sector_summary.sort_values("observations")
    ax.barh(ordered["sector"], ordered["observations"], color="#457b9d")
    ax.set_title("Latest snapshot sample size by sector")
    ax.set_xlabel("Website observations"); ax.set_ylabel("Source sector")
    ax.grid(axis="x", alpha=.25); fig.tight_layout()
    fig.savefig(RESULTS / "sector_sample_balance.png", dpi=180); plt.close(fig)

    # Aggregate figure 4: sector reachability and default hybrid negotiation.
    sr = latest.groupby("sector").agg(n=("website_id", "size"), reachable=("_reachable", "sum"),
        pq=("tls_default_group", lambda s: int(s.isin(PQ_GROUPS).sum()))).reset_index()
    sr["reachable_pct"] = 100 * sr["reachable"] / sr["n"]
    sr["default_pq_pct_reachable"] = 100 * sr["pq"] / sr["reachable"].replace(0, np.nan)
    sr.to_csv(RESULTS / "sector_metrics.csv", index=False)
    x = np.arange(len(sr)); width = .38
    fig, ax = plt.subplots(figsize=(10, 5))
    ax.bar(x-width/2, sr["reachable_pct"], width, label="Reachable")
    ax.bar(x+width/2, sr["default_pq_pct_reachable"], width, label="Default hybrid among reachable")
    ax.set_xticks(x, sr["sector"], rotation=35, ha="right")
    ax.set_ylabel("Percent"); ax.set_title("Reachability and default PQ negotiation by sector")
    ax.set_ylim(0, 100); ax.grid(axis="y", alpha=.25)
    ax.legend(frameon=False, loc="upper left", bbox_to_anchor=(1.01, 1))
    fig.tight_layout(rect=(0, 0, .84, 1)); fig.savefig(RESULTS / "sector_reachability_and_pq.png", dpi=180); plt.close(fig)

    write_reports(df, snapshot_summary, missing_report, sector_summary, metrics)
    return metrics

def main() -> None:
    metrics = write_outputs()
    print(f"Exploration complete: {metrics['observations']:,} observations, {metrics['unique_websites']:,} websites, {metrics['snapshots']} snapshots, {metrics['sectors']} sectors.")
    print(f"Reports and aggregate figures written to {RESULTS} and {REPORTS}.")

if __name__ == "__main__":
    main()
