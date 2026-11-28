from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    manual,
    new_report,
)


class iam_group_has_users(Check):
    """Check that every user group has at least one user."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        for group in iam_client.groups:
            report = new_report(self, iam_client, group, group.id, "group", group.name)
            if not group.members_loaded:
                manual(report, f"The members of user group {group.name} could not be read; review manually.")
            elif group.member_ids:
                report.status = "PASS"
                report.status_extended = f"User group {group.name} has {len(group.member_ids)} user(s)."
            else:
                report.status = "FAIL"
                report.status_extended = f"User group {group.name} has no users."
            findings.append(report)
        return findings
