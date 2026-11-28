from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    account_resource_id,
    manual_for_missing,
    new_report,
)


class iam_policy_no_full_wildcard(Check):
    """Check that no custom policy allows all actions on all resources."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        skipped = manual_for_missing(self, iam_client, account_resource_id(iam_client, "custom-policies"), "policy",
                                     "Custom policy wildcards", "custom_policies")
        if skipped:
            return [skipped]
        findings = []
        for policy in sorted((p for p in iam_client.permissions.values() if p.custom), key=lambda p: p.name):
            report = new_report(self, iam_client, policy, policy.id, "policy", policy.label)
            if policy.grants_everything:
                report.status = "FAIL"
                report.status_extended = f"Custom policy {policy.label} allows all actions on all resources (*:*)."
            else:
                report.status = "PASS"
                report.status_extended = f"Custom policy {policy.label} does not allow *:* permissions."
            findings.append(report)
        return findings
