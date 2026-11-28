from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    account_resource_id,
    manual,
    manual_for_missing,
    new_report,
)


class iam_operation_protection_enabled(Check):
    """Check that operation protection is enabled."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        resource_id = account_resource_id(iam_client, "operation-protection")
        if iam_client.protect_policy is None:
            return [manual_for_missing(self, iam_client, resource_id, "operation-protection", "Operation protection", "protect_policy")
                    or manual(new_report(self, iam_client, {}, resource_id, "operation-protection"), "The protection policy was not returned; review manually.")]
        report = new_report(self, iam_client, iam_client.protect_policy, resource_id, "operation-protection")
        if iam_client.protect_policy.operation_protection:
            report.status = "PASS"
            report.status_extended = "Operation protection is enabled for the account."
        else:
            report.status = "FAIL"
            report.status_extended = "Operation protection is not enabled for the account."
        return [report]
