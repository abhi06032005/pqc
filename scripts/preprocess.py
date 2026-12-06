"""Flatten source snapshots into a longitudinal, pseudonymous observation table."""
from __future__ import annotations

import json

import pandas as pd

from scripts.common import MANIFEST_PATH, MASTER_PATH, PROCESSED, flatten_observation

def build_master() -> pd.DataFrame:
    manifest = pd.read_csv(MANIFEST_PATH, dtype=str).fillna("")
    dated = manifest[manifest["record_type"] == "dated_snapshot"]
    rows = []
    for item in dated.to_dict("records"):
        source = PROCESSED.parent.parent / item["raw_file"]
        scan = json.loads(source.read_text(encoding="utf-8"))
        for record in scan["results"]:
            rows.append(flatten_observation(scan, record, item))
    frame = pd.DataFrame(rows)
    frame.sort_values(["measurement_timestamp", "website_id"], inplace=True, ignore_index=True)
    MASTER_PATH.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(MASTER_PATH, index=False, encoding="utf-8")
    return frame

def main() -> None:
    frame = build_master()
    print(f"Wrote {len(frame):,} observations for {frame['website_id'].nunique():,} pseudonymous websites across {frame['source_snapshot_id'].nunique()} snapshots.")

if __name__ == "__main__":
    main()
