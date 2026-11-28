from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cbr.cbr_client import cbr_client
from huaweicloud_compliance.providers.huaweicloud.services.cbr.lib.cbr_helpers import (
    describe_days,
    max_gap_hours,
    policy_gap_findings,
    policy_label,
    policy_report,
    retention_days,
    set_result,
    sorted_backup_policies,
)


class cbr_backup_retention_sufficient(Check):
    """Check that a backup policy keeps its backups for at least the minimum retention period.

    The retention is cbr_min_retention_days (default 35) or more. A policy that never cleans up
    its backups passes. Only backup policies that are not switched off are evaluated.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        minimum = cbr_client.config_int("cbr_min_retention_days")
        for policy in sorted_backup_policies(cbr_client):
            days = retention_days(policy)
            if days is None:
                result = ("MANUAL", f"The retention of {policy_label(policy)} could not be worked out (the schedule is not readable). Review it manually.")
            elif days >= minimum:
                result = ("PASS", f"{policy_label(policy)} keeps its backups for {describe_days(days)} (minimum: {minimum} days).")
            else:
                result = ("FAIL", f"{policy_label(policy)} keeps its backups for only {describe_days(days)} (minimum: {minimum} days).")
            findings.append(set_result(policy_report(self, cbr_client, policy), result))
        findings.extend(policy_gap_findings(self, cbr_client))
        return findings
