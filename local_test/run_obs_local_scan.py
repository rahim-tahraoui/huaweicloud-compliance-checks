"""
Print what every OBS check reports for the local data, as a table.

    python -m local_test.run_obs_local_scan
    python -m local_test.run_obs_local_scan --check obs_mysql_ssl_enabled
    python -m local_test.run_obs_local_scan --status MANUAL
    python -m local_test.run_obs_local_scan --data path/to/my_obs_data.json
"""
import argparse
from pathlib import Path

from local_test.obs_local_cloud import LocalCloud, discover_obs_check_ids, run_check


def main() -> int:
    ap = argparse.ArgumentParser(description="Run OBS checks against local data (offline).")
    ap.add_argument("--check", nargs="*", help="check ids to run (default: all OBS checks)")
    ap.add_argument("--status", choices=["PASS", "FAIL", "MANUAL"], help="only show this status")
    ap.add_argument("--data", type=Path, help="local data JSON file (default: local_data/obs_local_data.json)")
    args = ap.parse_args()

    cloud = LocalCloud(args.data)
    rows = []
    for check_id in args.check or discover_obs_check_ids():
        for f in run_check(check_id, cloud):
            if not args.status or f.status == args.status:
                rows.append((check_id, f.resource_id, f.status, f.status_extended))

    if not rows:
        print("No findings.")
        return 0
    w = [max(len(r[i]) for r in rows + [("Check", "Resource", "Status")]) for i in range(3)]
    print(f"{'Check':<{w[0]}}  {'Resource':<{w[1]}}  {'Status':<{w[2]}}  Detail")
    print("-" * (sum(w) + 12))
    for r in rows:
        print(f"{r[0]:<{w[0]}}  {r[1]:<{w[1]}}  {r[2]:<{w[2]}}  {r[3]}")
    counts = {s: sum(r[2] == s for r in rows) for s in ("PASS", "FAIL", "MANUAL")}
    print(f"\n{len(rows)} findings: {counts['PASS']} PASS, {counts['FAIL']} FAIL, {counts['MANUAL']} MANUAL")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
