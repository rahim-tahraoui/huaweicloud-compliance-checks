from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    evaluate_intended_attachments,
)


class iam_role_attached_to_intended_principals(Check):
    """Check that configured roles are attached only to their intended principals."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        return evaluate_intended_attachments(self, iam_client, "role", "iam_role_intended_attachments", "role")
