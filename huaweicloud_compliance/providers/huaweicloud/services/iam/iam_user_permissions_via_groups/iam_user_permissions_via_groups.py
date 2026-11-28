from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    account_resource_id,
    manual_for_missing,
    names_text,
    new_report,
)


class iam_user_permissions_via_groups(Check):
    """Check that IAM users have no directly attached permissions."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        skipped = manual_for_missing(self, iam_client, account_resource_id(iam_client, "user-permissions"), "user",
                                     "Direct user permissions", "role_assignments")
        if skipped:
            return [skipped]
        findings = []
        for user in iam_client.regular_users:
            direct = [iam_client.permission_of(a.role_id).label for a in iam_client.assignments_of("user", user.id)]
            report = new_report(self, iam_client, user, user.id, "user", user.name)
            if direct:
                report.status = "FAIL"
                report.status_extended = f"IAM user {user.name} has permissions attached directly: {names_text(direct)}."
            else:
                report.status = "PASS"
                report.status_extended = f"IAM user {user.name} has no directly attached permissions."
            findings.append(report)
        return findings
