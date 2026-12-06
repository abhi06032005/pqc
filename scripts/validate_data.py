"""Validate preserved snapshots against the upstream schema, dataset pin, and Git commits."""
from __future__ import annotations

import json
import subprocess
from collections import Counter

import pandas as pd
from jsonschema import Draft7Validator, FormatChecker

from scripts.common import (
    MANIFEST_PATH,
    PIN_PATH,
    PINNED_SCHEMA_PATH,
    PROCESSED,
    RAW,
    REPO,
    ROOT,
    SCHEMA_PATH,
    scan_json_files,
    sha256_bytes,
)


def _git_blob(commit: str, rel_path: str) -> bytes:
    return subprocess.check_output(["git", "-C", str(REPO), "show", f"{commit}:{rel_path}"])


def verify_provenance() -> tuple[dict[str, object], list[dict[str, str]]]:
    """Independently verify raw files against dataset_pin.json, source_manifest.csv, and upstream Git."""
    errors: list[dict[str, str]] = []
    if not PIN_PATH.is_file():
        errors.append({"file": PIN_PATH.name, "path": "pin", "message": "Missing data/dataset_pin.json"})
        return {"pin_verified": False, "upstream_git_verified": False}, errors

    pin = json.loads(PIN_PATH.read_text(encoding="utf-8"))
    manifest = pd.read_csv(MANIFEST_PATH, dtype=str).fillna("")
    manifest_by_file = {row["raw_file"]: row for row in manifest.to_dict("records")}
    git_available = (REPO / ".git").exists()

    pin_checked = 0
    git_checked = 0
    for entry in pin["snapshots"]:
        raw_rel = entry["raw_file"]
        raw_path = ROOT / raw_rel
        if not raw_path.is_file():
            errors.append({"file": raw_rel, "path": "raw_file", "message": "Preserved raw JSON missing"})
            continue

        actual_sha = sha256_bytes(raw_path.read_bytes())
        pin_checked += 1
        if actual_sha != entry["sha256"]:
            errors.append({"file": raw_rel, "path": "sha256", "message": f"Pin checksum mismatch: {actual_sha} != {entry['sha256']}"})

        mrow = manifest_by_file.get(raw_rel)
        if not mrow:
            errors.append({"file": raw_rel, "path": "source_manifest", "message": "Missing from source_manifest.csv"})
        elif mrow["sha256"] != actual_sha or mrow["commit_sha"] != entry["commit_sha"]:
            errors.append({"file": raw_rel, "path": "source_manifest", "message": "Manifest entry disagrees with pin/raw bytes"})

        if git_available:
            git_bytes = _git_blob(entry["commit_sha"], entry["source_path"])
            git_sha = sha256_bytes(git_bytes)
            grade_sha = sha256_bytes(_git_blob(entry["commit_sha"], "scanner/internal/grade/grade.go"))
            scan_sha = sha256_bytes(_git_blob(entry["commit_sha"], "scanner/internal/scan/scan.go"))
            git_checked += 1
            if git_sha != actual_sha:
                errors.append({"file": raw_rel, "path": "git_blob", "message": f"Upstream commit {entry['commit_sha']} bytes disagree with raw file"})
            if grade_sha != entry["grading_code_sha256"]:
                errors.append({"file": raw_rel, "path": "grade.go", "message": f"Grading code hash mismatch at {entry['commit_sha']}"})
            if scan_sha != entry["scan_code_sha256"]:
                errors.append({"file": raw_rel, "path": "scan.go", "message": f"Scan code hash mismatch at {entry['commit_sha']}"})

    summary = {
        "pinned_head_commit": pin["pinned_head_commit"],
        "pin_entries_verified": pin_checked,
        "upstream_git_available": git_available,
        "upstream_git_entries_verified": git_checked,
        "pin_verified": pin_checked == len(pin["snapshots"]) and not errors,
        "upstream_git_verified": git_available and git_checked == len(pin["snapshots"]) and not errors,
    }
    return summary, errors


def validate_snapshots() -> list[dict[str, str]]:
    """Validate raw JSON snapshots against upstream JSON schema, uniqueness, and provenance."""
    schema_file = SCHEMA_PATH if SCHEMA_PATH.is_file() else PINNED_SCHEMA_PATH
    schema = json.loads(schema_file.read_text(encoding="utf-8"))
    validator = Draft7Validator(schema, format_checker=FormatChecker())
    errors: list[dict[str, str]] = []
    for path in scan_json_files():
        data = json.loads(path.read_text(encoding="utf-8"))
        for error in validator.iter_errors(data):
            errors.append({"file": path.name, "path": ".".join(map(str, error.absolute_path)), "message": error.message})
        hosts = [row.get("host") for row in data.get("results", [])]
        duplicates = [host for host, count in Counter(hosts).items() if count > 1]
        if duplicates:
            errors.append({"file": path.name, "path": "results.host", "message": f"Duplicate website records: {len(duplicates)}"})
        for row in data.get("results", []):
            if row.get("reachable") is False and row.get("grade") is not None:
                errors.append({"file": path.name, "path": f"results[{row.get('host')}].grade", "message": "Unreachable record has a non-null grade"})
            if row.get("reachable") is True and row.get("grade") is None:
                errors.append({"file": path.name, "path": f"results[{row.get('host')}].grade", "message": "Reachable record has a null grade"})
            if row.get("reachable") is False and row.get("hndlRisk") != 0:
                errors.append({"file": path.name, "path": f"results[{row.get('host')}].hndlRisk", "message": "Unexpected non-zero HNDL for unreachable record"})

    _, prov_errors = verify_provenance()
    errors.extend(prov_errors)
    return errors


def main() -> None:
    prov_summary, _ = verify_provenance()
    errors = validate_snapshots()
    PROCESSED.mkdir(parents=True, exist_ok=True)
    report = {
        "snapshot_files": len(scan_json_files()),
        "schema": "upstream schemas/scan.schema.json (or pinned copy)",
        "provenance": prov_summary,
        "errors": errors,
    }
    (PROCESSED / "validation_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    if errors:
        for item in errors[:30]:
            print(f"ERROR {item['file']} {item['path']}: {item['message']}")
        raise SystemExit(f"Validation failed with {len(errors)} error(s)")
    print(
        f"Validated {report['snapshot_files']} dated snapshot(s); "
        f"pin_verified={prov_summary['pin_verified']}, "
        f"upstream_git_verified={prov_summary['upstream_git_verified']}."
    )


if __name__ == "__main__":
    main()
