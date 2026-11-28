"""
Print what every ELB check reports for the local data, as a table.

    python -m local_test.run_elb_local_scan
    python -m local_test.run_elb_local_scan --check elb_pool_member_healthy
    python -m local_test.run_elb_local_scan --status FAIL
    python -m local_test.run_elb_local_scan --data path\\to\\my_local_data.json --page-cap 2
"""
import argparse
from pathlib import Path

from local_test.local_cloud import LocalCloud, discover_elb_check_ids, run_check


def main() -> int:
    ap = argparse.ArgumentParser(description="Run ELB checks against local data (offline).")
    ap.add_argument("--check", nargs="*", help="check ids to run (default: all ELB checks)")
    ap.add_argument("--status", choices=["PASS", "FAIL"], help="only show this status")
    ap.add_argument("--data", type=Path, help="local data JSON file (default: local_data/elb_local_data.json)")
    ap.add_argument("--page-cap", type=int, help="make the local API return at most N items per page")
    args = ap.parse_args()

    cloud = LocalCloud(args.data, args.page_cap)
    rows = []
    for check_id in args.check or discover_elb_check_ids():
        for f in run_check(check_id, cloud.elb):
            if not args.status or f.status == args.status:
                rows.append((check_id, f.resource_id, f.region, f.status, f.status_extended))

    if not rows:
        print("No findings.")
        return 0
    w = [max(len(r[i]) for r in rows + [("Check", "Resource", "Region", "Status", "")]) for i in range(4)]
    print(f"{'Check':<{w[0]}}  {'Resource':<{w[1]}}  {'Region':<{w[2]}}  {'Status':<{w[3]}}  Detail")
    print("-" * (sum(w) + 8 + 6))
    for r in rows:
        print(f"{r[0]:<{w[0]}}  {r[1]:<{w[1]}}  {r[2]:<{w[2]}}  {r[3]:<{w[3]}}  {r[4]}")
    fails = sum(r[3] == "FAIL" for r in rows)
    print(f"\n{len(rows)} findings: {len(rows) - fails} PASS, {fails} FAIL")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
