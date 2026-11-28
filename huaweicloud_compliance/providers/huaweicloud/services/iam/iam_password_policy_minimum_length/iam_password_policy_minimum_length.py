from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    account_resource_id,
    manual,
    manual_for_missing,
    new_report,
)


class iam_password_policy_minimum_length(Check):
    """Check that the IAM password policy requires at least the configured minimum length."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        resource_id = account_resource_id(iam_client, "password-policy")
        if iam_client.password_policy is None:
            return [manual_for_missing(self, iam_client, resource_id, "password-policy", "The password length", "password_policy")
                    or manual(new_report(self, iam_client, {}, resource_id, "password-policy"), "The password policy was not returned; review manually.")]
        minimum = iam_client.config_int("iam_password_min_length", 1)
        length = iam_client.password_policy.minimum_password_length
        report = new_report(self, iam_client, iam_client.password_policy, resource_id, "password-policy")
        if length >= minimum:
            report.status = "PASS"
            report.status_extended = f"The IAM password policy requires at least {length} characters (minimum {minimum})."
        else:
            report.status = "FAIL"
            report.status_extended = f"The IAM password policy requires only {length} characters, less than the required {minimum}."
        return [report]
