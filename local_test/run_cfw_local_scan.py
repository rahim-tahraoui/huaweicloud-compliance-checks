"""Print the findings of every CFW check against the local data (no network, no credentials).

    python -m local_test.run_cfw_local_scan
    python -m local_test.run_cfw_local_scan --status FAIL
    python -m local_test.run_cfw_local_scan --check cfw_tags_configured
"""
import argparse

from local_test.cfw_local_cloud import LocalCloud, discover_cfw_check_ids, run_check


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--status", choices=["PASS", "FAIL", "MANUAL"])
    parser.add_argument("--check")
    args = parser.parse_args()
    cloud = LocalCloud()
    for check_id in discover_cfw_check_ids():
        if args.check and check_id != args.check:
            continue
        for finding in run_check(check_id, cloud):
            if args.status and finding.status != args.status:
                continue
            print(f"{check_id:42} {finding.status:7} {finding.region:15} {finding.resource_id:28} {finding.status_extended}")


if __name__ == "__main__":
    main()
