from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    account_resource_id,
    manual,
    manual_for_missing,
    new_report,
)


class iam_access_key_management_enabled(Check):
    """Check that access key management is in the expected state."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        resource_id = account_resource_id(iam_client, "access-key-management")
        policy = iam_client.protect_policy
        if policy is None or policy.manage_accesskey is None:
            return [manual_for_missing(self, iam_client, resource_id, "access-key-management", "Access key management", "protect_policy")
                    or manual(new_report(self, iam_client, {}, resource_id, "access-key-management"), "The access key management setting was not returned; review manually.")]
        expected = iam_client.config_bool("iam_access_key_management_expected")
        word = {True: "enabled", False: "disabled"}
        report = new_report(self, iam_client, policy, resource_id, "access-key-management")
        if policy.manage_accesskey == expected:
            report.status = "PASS"
            report.status_extended = f"Access key management is {word[expected]}, as required."
        else:
            report.status = "FAIL"
            report.status_extended = f"Access key management is {word[policy.manage_accesskey]} but should be {word[expected]}."
        return [report]
