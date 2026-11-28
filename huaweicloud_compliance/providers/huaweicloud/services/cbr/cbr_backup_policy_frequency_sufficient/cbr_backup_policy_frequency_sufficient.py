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


class cbr_backup_policy_frequency_sufficient(Check):
    """Check that a backup policy runs at least as often as the minimum frequency.

    The longest time between two scheduled backups must not exceed cbr_backup_max_interval_hours
    (default 24). Only backup policies that are not switched off are evaluated.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        limit = cbr_client.config_int("cbr_backup_max_interval_hours")
        for policy in sorted_backup_policies(cbr_client):
            gap = max_gap_hours(policy.patterns)
            if gap is None:
                result = (
                    "MANUAL",
                    f"The schedule of {policy_label(policy)} could not be read (rules: {'; '.join(policy.patterns) or 'none'}). Review it manually.",
                )
            elif gap <= limit:
                result = ("PASS", f"{policy_label(policy)} backs up at least every {gap:g} hour(s) (limit: {limit} hours).")
            else:
                result = ("FAIL", f"{policy_label(policy)} leaves up to {gap:g} hour(s) between backups (limit: {limit} hours).")
            findings.append(set_result(policy_report(self, cbr_client, policy), result))
        findings.extend(policy_gap_findings(self, cbr_client))
        return findings
