from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    manual,
    new_report,
)
from datetime import datetime, timezone

from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_service import parse_iam_time


class iam_user_access_key_rotated(Check):
    """Check that active access keys are not older than the configured number of days."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        max_days = iam_client.config_int("iam_access_key_max_age_days", 1)
        now = datetime.now(timezone.utc)
        findings = []
        for user in iam_client.regular_users:
            if user.access_keys is not None and not user.active_access_keys:
                continue
            report = new_report(self, iam_client, user, user.id, "user", user.name)
            if user.access_keys is None:
                manual(report, f"The access keys of IAM user {user.name} could not be read; review manually.")
                findings.append(report)
                continue
            stale, unknown = [], []
            for key in user.active_access_keys:
                created = parse_iam_time(key.create_time)
                if created is None:
                    unknown.append(key.masked)
                elif (now - created).days > max_days:
                    stale.append(f"{key.masked} ({(now - created).days} days)")
            if stale:
                report.status = "FAIL"
                report.status_extended = f"IAM user {user.name} has access key(s) older than {max_days} days: {', '.join(stale)}."
            elif unknown:
                manual(report, f"The age of access key(s) {', '.join(unknown)} of IAM user {user.name} is unknown; review manually.")
            else:
                report.status = "PASS"
                report.status_extended = f"The active access keys of IAM user {user.name} were created within the last {max_days} days."
            findings.append(report)
        return findings
