from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    manual,
    new_report,
)
from datetime import datetime, timezone

from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_service import parse_iam_time


class iam_user_password_age(Check):
    """Check that IAM user passwords are not older than the configured number of days."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        max_days = iam_client.config_int("iam_password_max_age_days", 1)
        now = datetime.now(timezone.utc)
        findings = []
        for user in iam_client.regular_users:
            if not user.enabled or not user.has_console_access:
                continue
            report = new_report(self, iam_client, user, user.id, "user", user.name)
            changed = parse_iam_time(user.pwd_create_time) or parse_iam_time(user.create_time)
            if changed is None:
                manual(report, f"The password age of IAM user {user.name} is unknown because the API returned no password or creation time.")
            elif (now - changed).days > max_days:
                report.status = "FAIL"
                report.status_extended = f"The password of IAM user {user.name} was last changed {(now - changed).days} days ago, more than {max_days} days."
            else:
                report.status = "PASS"
                report.status_extended = f"The password of IAM user {user.name} was changed {(now - changed).days} days ago (limit {max_days})."
            findings.append(report)
        return findings
