from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    account_resource_id,
    manual,
    manual_for_missing,
    new_report,
)


class iam_password_policy_strength(Check):
    """Check that the IAM password policy meets the strength requirements."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        resource_id = account_resource_id(iam_client, "password-policy")
        if iam_client.password_policy is None:
            return [manual_for_missing(self, iam_client, resource_id, "password-policy", "The password strength", "password_policy")
                    or manual(new_report(self, iam_client, {}, resource_id, "password-policy"), "The password policy was not returned; review manually.")]
        policy = iam_client.password_policy
        min_types = iam_client.config_int("iam_password_min_char_types", 1)
        max_repeat = iam_client.config_int("iam_password_max_consecutive_identical_chars", 1)
        issues = []
        if policy.password_char_combination < min_types:
            issues.append(f"it requires {policy.password_char_combination} character type(s), fewer than {min_types}")
        if not 0 < policy.maximum_consecutive_identical_chars <= max_repeat:
            if policy.maximum_consecutive_identical_chars:
                issues.append(f"identical consecutive characters are limited to {policy.maximum_consecutive_identical_chars}, more than {max_repeat}")
            else:
                issues.append(f"there is no limit on identical consecutive characters (should be {max_repeat} or fewer)")
        if iam_client.config_bool("iam_password_require_not_username") and not policy.password_not_username_or_invert:
            issues.append("passwords may equal the user name or its reverse")
        report = new_report(self, iam_client, policy, resource_id, "password-policy")
        if issues:
            report.status = "FAIL"
            report.status_extended = "The IAM password policy does not meet the strength requirements: " + "; ".join(issues) + "."
        else:
            report.status = "PASS"
            report.status_extended = "The IAM password policy meets the strength requirements."
        return [report]
