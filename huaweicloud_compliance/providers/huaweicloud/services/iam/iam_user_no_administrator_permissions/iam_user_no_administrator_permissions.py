from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    account_resource_id,
    manual,
    manual_for_missing,
    names_text,
    new_report,
    permissions_of_user,
)


class iam_user_no_administrator_permissions(Check):
    """Check that no IAM user has administrator permissions."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        skipped = manual_for_missing(self, iam_client, account_resource_id(iam_client, "administrators"), "user",
                                     "Administrator permissions", "role_assignments", "groups")
        if skipped:
            return [skipped]
        members_incomplete = "group_members" in iam_client.unavailable
        findings = []
        for user in iam_client.regular_users:
            report = new_report(self, iam_client, user, user.id, "user", user.name)
            admin = {f"{p.label} ({via})" for p, via in permissions_of_user(iam_client, user.id) if iam_client.is_admin_permission(p)}
            if admin:
                report.status = "FAIL"
                report.status_extended = f"IAM user {user.name} has administrator permissions: {names_text(admin)}."
            elif members_incomplete:
                manual(report, f"IAM user {user.name} has no administrator permissions in the readable data, but the members of some user groups could not be read; review manually.")
            else:
                report.status = "PASS"
                report.status_extended = f"IAM user {user.name} has no administrator permissions."
            findings.append(report)
        return findings
