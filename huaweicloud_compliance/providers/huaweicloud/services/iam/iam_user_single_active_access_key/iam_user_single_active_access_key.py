from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    manual,
    new_report,
)


class iam_user_single_active_access_key(Check):
    """Check that IAM users have at most one active access key."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        for user in iam_client.regular_users:
            report = new_report(self, iam_client, user, user.id, "user", user.name)
            if user.access_keys is None:
                manual(report, f"The access keys of IAM user {user.name} could not be read; review manually.")
            elif len(user.active_access_keys) > 1:
                report.status = "FAIL"
                report.status_extended = f"IAM user {user.name} has {len(user.active_access_keys)} active access keys."
            else:
                report.status = "PASS"
                report.status_extended = f"IAM user {user.name} has {len(user.active_access_keys)} active access key(s)."
            findings.append(report)
        return findings
