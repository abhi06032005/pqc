"""Validate preserved snapshots against the upstream JSON Schema."""
from __future__ import annotations

import json
from collections import Counter

from jsonschema import Draft7Validator, FormatChecker

from scripts.common import PROCESSED, REPO, scan_json_files

def validate_snapshots() -> list[dict[str, str]]:
    schema = json.loads((REPO / "schemas" / "scan.schema.json").read_text(encoding="utf-8"))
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
    return errors

def main() -> None:
    errors = validate_snapshots()
    PROCESSED.mkdir(parents=True, exist_ok=True)
    report = {"snapshot_files": len(scan_json_files()), "schema": "upstream schemas/scan.schema.json", "errors": errors}
    (PROCESSED / "validation_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    if errors:
        for item in errors[:30]:
            print(f"ERROR {item['file']} {item['path']}: {item['message']}")
        raise SystemExit(f"Validation failed with {len(errors)} error(s)")
    print(f"Validated {report['snapshot_files']} dated snapshot(s); no schema or uniqueness errors.")

if __name__ == "__main__":
    main()
