"""Preserve dated Q-Day India scan files from pinned upstream Git commits.

This script only reads Git history and JSON files. It never imports or runs a scanner.
By default it enforces data/dataset_pin.json for strict reproducibility.
"""
from __future__ import annotations

import argparse
import csv
import json
import subprocess
from pathlib import Path

from scripts.common import PIN_PATH, PROCESSED, RAW, REPO, parse_timestamp, sha256_bytes

REPOSITORY_URL = "https://github.com/JyotirmoyLaha/Q-Day-India.git"


def git(repo: Path, *args: str, binary: bool = False) -> str | bytes:
    """Execute a git command inside the local upstream repository clone."""
    result = subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)
    return result.stdout if binary else result.stdout.decode("utf-8").strip()


def source_commit(repo: Path, source_path: str) -> str:
    """Return latest commit SHA touching source_path in upstream history."""
    value = git(repo, "log", "--all", "-1", "--format=%H", "--diff-filter=ACMRT", "--", source_path)
    if not value:
        raise RuntimeError(f"No historical add/modify commit found for {source_path}")
    return str(value)


def snapshot_record(
    repo: Path,
    source_path: str,
    raw_name: str,
    record_type: str,
    pinned_entry: dict[str, object] | None = None,
) -> dict[str, str]:
    """Extract and verify raw snapshot bytes at a pinned (or discovered) commit."""
    commit = str(pinned_entry["commit_sha"]) if pinned_entry else source_commit(repo, source_path)
    payload = git(repo, "show", f"{commit}:{source_path}", binary=True)
    assert isinstance(payload, bytes)
    actual_sha = sha256_bytes(payload)
    if pinned_entry and actual_sha != pinned_entry["sha256"]:
        raise RuntimeError(
            f"Pinned SHA-256 mismatch for {source_path} at {commit}: "
            f"expected {pinned_entry['sha256']}, got {actual_sha}"
        )

    parsed = json.loads(payload)
    if pinned_entry and len(parsed["results"]) != int(pinned_entry["observation_count"]):
        raise RuntimeError(
            f"Pinned observation count mismatch for {source_path}: "
            f"expected {pinned_entry['observation_count']}, got {len(parsed['results'])}"
        )

    timestamp = parsed["scannedAt"]
    measurement_date = parse_timestamp(timestamp).date().isoformat()
    target = RAW / raw_name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(payload)

    commit_date = str(git(repo, "show", "-s", "--format=%cI", commit))
    score_bytes = git(repo, "show", f"{commit}:scanner/internal/grade/grade.go", binary=True)
    scan_bytes = git(repo, "show", f"{commit}:scanner/internal/scan/scan.go", binary=True)
    assert isinstance(score_bytes, bytes) and isinstance(scan_bytes, bytes)
    grade_sha = sha256_bytes(score_bytes)
    scan_sha = sha256_bytes(scan_bytes)
    if pinned_entry:
        if grade_sha != pinned_entry["grading_code_sha256"]:
            raise RuntimeError(f"Grading code SHA-256 mismatch at {commit}: {grade_sha}")
        if scan_sha != pinned_entry["scan_code_sha256"]:
            raise RuntimeError(f"Scan code SHA-256 mismatch at {commit}: {scan_sha}")

    return {
        "record_type": record_type,
        "source_repository": REPOSITORY_URL,
        "source_path": source_path,
        "source_url": f"https://github.com/JyotirmoyLaha/Q-Day-India/blob/{commit}/{source_path}",
        "commit_sha": commit,
        "commit_date": commit_date,
        "measurement_timestamp": timestamp,
        "measurement_date": measurement_date,
        "raw_file": target.relative_to(RAW.parent.parent).as_posix(),
        "sha256": actual_sha,
        "scanner_version": parsed["scannerVersion"],
        "go_version": parsed["goVersion"],
        "grading_code_sha256": grade_sha,
        "scan_code_sha256": scan_sha,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=REPO, help="Full local clone of Q-Day India")
    parser.add_argument(
        "--unpinned",
        action="store_true",
        help="Discover latest upstream snapshots instead of enforcing data/dataset_pin.json",
    )
    args = parser.parse_args()
    repo = args.repo.resolve()
    if not (repo / ".git").exists():
        repo.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", REPOSITORY_URL, str(repo)], check=True)

    RAW.mkdir(parents=True, exist_ok=True)
    PROCESSED.mkdir(parents=True, exist_ok=True)

    records: list[dict[str, str]] = []
    if not args.unpinned and PIN_PATH.is_file():
        pin = json.loads(PIN_PATH.read_text(encoding="utf-8"))
        for entry in pin["snapshots"]:
            raw_name = Path(entry["raw_file"]).name
            records.append(
                snapshot_record(
                    repo,
                    entry["source_path"],
                    raw_name,
                    entry["record_type"],
                    pinned_entry=entry,
                )
            )
    else:
        historical_paths = git(repo, "log", "--all", "--format=", "--name-only", "--", "data/scans")
        assert isinstance(historical_paths, str)
        paths = sorted(
            {
                line.strip()
                for line in historical_paths.splitlines()
                if line.strip().startswith("data/scans/") and line.strip().endswith(".json")
            }
        )
        if not paths:
            raise RuntimeError("No dated measurement snapshots found in repository history")
        for source_path in paths:
            records.append(snapshot_record(repo, source_path, Path(source_path).name, "dated_snapshot"))
        records.append(snapshot_record(repo, "data/latest.json", "latest.json", "latest_alias"))

    records.sort(key=lambda row: (row["record_type"] == "latest_alias", row["measurement_timestamp"], row["source_path"]))

    manifest = PROCESSED / "source_manifest.csv"
    with manifest.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)
    dated_count = sum(1 for r in records if r["record_type"] == "dated_snapshot")
    print(f"Preserved {dated_count} pinned dated snapshots and latest.json; manifest: {manifest}")
    for record in records:
        if record["record_type"] == "dated_snapshot":
            print(f"  {record['measurement_timestamp']} {record['commit_sha'][:12]} {record['sha256'][:12]}")


if __name__ == "__main__":
    main()
