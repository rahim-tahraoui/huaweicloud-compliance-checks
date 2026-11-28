"""
Print what the new WAF checks report for the local data, as a table.

    python -m local_test.run_waf_local_scan
    python -m local_test.run_waf_local_scan --check waf_domain_tls_version_secure
    python -m local_test.run_waf_local_scan --status FAIL
    python -m local_test.run_waf_local_scan --all-checks      # also the existing waf_enabled check
    python -m local_test.run_waf_local_scan --data path/to/my_waf_data.json --page-cap 1
"""
import argparse
from pathlib import Path

from local_test.waf_local_cloud import LocalCloud, discover_waf_check_ids, run_check


def main() -> int:
    ap = argparse.ArgumentParser(description="Run WAF checks against local data (offline).")
    ap.add_argument("--check", nargs="*", help="check ids to run (default: the new WAF checks)")
    ap.add_argument("--all-checks", action="store_true", help="run every WAF check, not only the new ones")
    ap.add_argument("--status", choices=["PASS", "FAIL", "MANUAL"], help="only show this status")
    ap.add_argument("--data", type=Path, help="local data JSON file (default: local_data/waf_local_data.json)")
    ap.add_argument("--page-cap", type=int, help="make the local API return at most N items per page")
    args = ap.parse_args()

    cloud = LocalCloud(args.data, args.page_cap)
    rows = []
    for check_id in args.check or discover_waf_check_ids(only_new=not args.all_checks):
        for f in run_check(check_id, cloud):
            if not args.status or f.status == args.status:
                rows.append((check_id, f.region, f.resource_id, f.status, f.status_extended))
    if not rows:
        print("No findings.")
        return 0
    w = [max(len(r[i]) for r in rows + [("Check", "Region", "Resource", "Status", "")]) for i in range(4)]
    print(f"{'Check':<{w[0]}}  {'Region':<{w[1]}}  {'Resource':<{w[2]}}  {'Status':<{w[3]}}  Detail")
    print("-" * (sum(w) + 8 + 6))
    for r in rows:
        print(f"{r[0]:<{w[0]}}  {r[1]:<{w[1]}}  {r[2]:<{w[2]}}  {r[3]:<{w[3]}}  {r[4]}")
    counts = {s: sum(r[3] == s for r in rows) for s in ("PASS", "FAIL", "MANUAL")}
    print(f"\n{len(rows)} findings: {counts['PASS']} PASS, {counts['FAIL']} FAIL, {counts['MANUAL']} MANUAL")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
