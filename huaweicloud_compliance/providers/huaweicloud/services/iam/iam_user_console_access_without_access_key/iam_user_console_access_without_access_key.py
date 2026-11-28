from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    manual,
    new_report,
)


class iam_user_console_access_without_access_key(Check):
    """Check that console users have no access keys."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        for user in iam_client.regular_users:
            if not user.has_console_access:
                continue
            report = new_report(self, iam_client, user, user.id, "user", user.name)
            if user.access_keys is None:
                manual(report, f"The access keys of IAM user {user.name} could not be read; review manually.")
            elif user.access_keys:
                report.status = "FAIL"
                report.status_extended = f"IAM user {user.name} has a console password and {len(user.access_keys)} access key(s)."
            else:
                report.status = "PASS"
                report.status_extended = f"IAM user {user.name} has a console password and no access keys."
            findings.append(report)
        return findings
