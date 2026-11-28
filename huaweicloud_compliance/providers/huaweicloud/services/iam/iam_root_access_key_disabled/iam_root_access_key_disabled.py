from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    ROOT_UNKNOWN,
    account_resource_id,
    manual,
    new_report,
    root_user_model,
)


class iam_root_access_key_disabled(Check):
    """Check that the root account has no active access key."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        resource_id = account_resource_id(iam_client, "root-user")
        if not iam_client.root_user_id:
            return [manual(new_report(self, iam_client, {}, resource_id, "root"), ROOT_UNKNOWN)]
        if iam_client.root_access_keys is None:
            return [manual(new_report(self, iam_client, {}, resource_id, "root"),
                           "The access keys of the root user could not be read. Check the IAM permissions of the scanning credentials and review manually.")]
        report = new_report(self, iam_client, root_user_model(iam_client), resource_id, "root")
        active = [k for k in iam_client.root_access_keys if k.is_active]
        if active:
            report.status = "FAIL"
            report.status_extended = f"The root account has {len(active)} active access key(s): {', '.join(k.masked for k in active)}."
        else:
            report.status = "PASS"
            report.status_extended = "The root account has no active access key."
        return [report]
