"""Direct raw-JSON recomputation verifier (bypasses master_dataset.csv; shares scoring helpers)."""
from __future__ import annotations

import json

from scripts.common import PQ_GROUPS, RESULTS, recompute_grade, recompute_hndl, scan_json_files


def verify_directly_from_raw_json() -> dict[str, object]:
    """Recompute all headline cohort counts, PQ rates, HNDL sums, and trajectories directly from data/raw/*.json."""
    files = scan_json_files()
    total_obs = 0
    total_reach = 0
    total_unreach = 0
    unique_hosts: set[str] = set()
    by_snap: dict[str, dict[str, object]] = {}
    stable_hosts: dict[str, dict[str, tuple[bool, bool, str | None]]] = {}

    for path in files:
        sid = path.stem
        payload = json.loads(path.read_text(encoding="utf-8"))
        rows = payload["results"]
        snap_reach = 0
        snap_pq = 0
        snap_hndl_sum = 0
        snap_grade_mismatches = 0
        snap_hndl_mismatches = 0
        for r in rows:
            total_obs += 1
            host = r["host"].lower()
            unique_hosts.add(host)
            reach = bool(r["reachable"])
            if reach:
                total_reach += 1
                snap_reach += 1
                pq_def = r["tls"]["defaultGroup"] in PQ_GROUPS
                if pq_def:
                    snap_pq += 1
                snap_hndl_sum += int(r["hndlRisk"])
                row_view = {
                    "reachable": True,
                    "tls_max_version": r["tls"]["maxVersion"],
                    "cert_valid": r["cert"]["valid"],
                    "tls_default_group": r["tls"]["defaultGroup"],
                    "tls_pq_x25519mlkem768": r["tls"]["pqHybrid"].get("x25519mlkem768"),
                    "tls_pq_secp256r1mlkem768": r["tls"]["pqHybrid"].get("secp256r1mlkem768"),
                    "tls_pq_secp384r1mlkem1024": r["tls"]["pqHybrid"].get("secp384r1mlkem1024"),
                    "tls_legacy_enabled": r["tls"]["legacyEnabled"],
                    "probe_tls13_ok": r["probes"]["tls13"]["ok"],
                    "sector": r["sector"],
                    "shelf_life_years": r["shelfLifeYears"],
                }
                if recompute_grade(row_view) != r["grade"]:
                    snap_grade_mismatches += 1
                if recompute_hndl(row_view) != r["hndlRisk"]:
                    snap_hndl_mismatches += 1
            else:
                total_unreach += 1
                pq_def = False
                if r["grade"] is not None or r["hndlRisk"] != 0:
                    snap_grade_mismatches += 1
            if sid >= "2026-10-22":
                stable_hosts.setdefault(host, {})[sid] = (reach, pq_def, r["grade"])

        by_snap[sid] = {
            "n_total": len(rows),
            "n_reachable": snap_reach,
            "n_unreachable": len(rows) - snap_reach,
            "n_default_pq": snap_pq,
            "cc_pq_pct": round(100.0 * snap_pq / snap_reach, 3),
            "cc_hndl_mean": round(snap_hndl_sum / snap_reach, 3),
            "naive_hndl_mean": round(snap_hndl_sum / len(rows), 3),
            "grade_mismatches": snap_grade_mismatches,
            "hndl_mismatches": snap_hndl_mismatches,
        }

    # Check S2..S8 stable cohort metrics directly from raw host keys
    stable_sids = sorted(k for k in by_snap if k >= "2026-10-22")
    s2_id, s8_id = stable_sids[0], stable_sids[-1]
    both_r = [h for h, m in stable_hosts.items() if m[s2_id][0] and m[s8_id][0]]
    pq_up = sum(1 for h in both_r if not stable_hosts[h][s2_id][1] and stable_hosts[h][s8_id][1])
    pq_down = sum(1 for h in both_r if stable_hosts[h][s2_id][1] and not stable_hosts[h][s8_id][1])

    out = {
        "raw_snapshots": len(files),
        "raw_total_observations": total_obs,
        "raw_unique_hosts": len(unique_hosts),
        "raw_total_reachable": total_reach,
        "raw_total_unreachable": total_unreach,
        "raw_stable_cohort_hosts": len(stable_hosts),
        "raw_s2_to_s8_both_reachable": len(both_r),
        "raw_s2_to_s8_pq_up": pq_up,
        "raw_s2_to_s8_pq_down": pq_down,
        "by_snapshot": by_snap,
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "raw_json_independent_audit.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def main() -> None:
    res = verify_directly_from_raw_json()
    print(
        f"Direct raw JSON audit complete: {res['raw_total_observations']} observations, "
        f"{res['raw_unique_hosts']} hosts, {res['raw_total_unreachable']} unreachable, "
        f"S2->S8 matched={res['raw_s2_to_s8_both_reachable']} (+{res['raw_s2_to_s8_pq_up']}/-{res['raw_s2_to_s8_pq_down']})."
    )


if __name__ == "__main__":
    main()
