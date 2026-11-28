"""
Print what the KMS checks report for the local data, as a table.

    python -m local_test.run_kms_local_scan
    python -m local_test.run_kms_local_scan --check kms_key_algorithm_secure --status FAIL
    python -m local_test.run_kms_local_scan --new-only        # only the two new checks
    python -m local_test.run_kms_local_scan --data path/to/my_kms_data.json --page-cap 1
"""
import argparse
from pathlib import Path

from local_test.kms_local_cloud import LocalCloud, discover_kms_check_ids, run_check


def main() -> int:
    ap = argparse.ArgumentParser(description="Run KMS checks against local data (offline).")
    ap.add_argument("--check", nargs="*", help="check ids to run (default: all four KMS checks)")
    ap.add_argument("--new-only", action="store_true", help="run only the two new checks")
    ap.add_argument("--status", choices=["PASS", "FAIL", "MANUAL"], help="only show this status")
    ap.add_argument("--data", type=Path, help="local data JSON file (default: local_data/kms_local_data.json)")
    ap.add_argument("--page-cap", type=int, help="make the local API return at most N items per page")
    args = ap.parse_args()

    cloud = LocalCloud(args.data, args.page_cap)
    rows = []
    for check_id in args.check or discover_kms_check_ids(only_new=args.new_only):
        for f in run_check(check_id, cloud.kms):
            if not args.status or f.status == args.status:
                rows.append((check_id, f.region, f.resource_name or f.resource_id, f.status, f.status_extended))
    if not rows:
        print("No findings.")
        return 0
    w = [max(len(r[i]) for r in rows + [("Check", "Region", "Key", "Status", "")]) for i in range(4)]
    print(f"{'Check':<{w[0]}}  {'Region':<{w[1]}}  {'Key':<{w[2]}}  {'Status':<{w[3]}}  Detail")
    print("-" * (sum(w) + 8 + 6))
    for r in rows:
        print(f"{r[0]:<{w[0]}}  {r[1]:<{w[1]}}  {r[2]:<{w[2]}}  {r[3]:<{w[3]}}  {r[4]}")
    counts = {s: sum(r[3] == s for r in rows) for s in ("PASS", "FAIL", "MANUAL")}
    print(f"\n{len(rows)} findings: {counts['PASS']} PASS, {counts['FAIL']} FAIL, {counts['MANUAL']} MANUAL")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
