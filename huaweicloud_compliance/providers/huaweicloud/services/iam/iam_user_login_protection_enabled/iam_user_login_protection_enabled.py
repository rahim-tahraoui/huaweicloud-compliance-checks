from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    account_resource_id,
    manual_for_missing,
    new_report,
)


class iam_user_login_protection_enabled(Check):
    """Check that login protection is enabled for IAM users."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        skipped = manual_for_missing(self, iam_client, account_resource_id(iam_client, "login-protection"), "user",
                                     "Login protection", "login_protects")
        if skipped:
            return [skipped]
        findings = []
        for user in iam_client.regular_users:
            if not user.enabled:
                continue
            report = new_report(self, iam_client, user, user.id, "user", user.name)
            protect = iam_client.login_protects.get(user.id)
            if protect is not None and protect.enabled:
                report.status = "PASS"
                report.status_extended = f"Login protection is enabled for IAM user {user.name} ({protect.verification_method or 'method not returned'})."
            else:
                report.status = "FAIL"
                report.status_extended = f"Login protection is not enabled for IAM user {user.name}."
            findings.append(report)
        return findings
