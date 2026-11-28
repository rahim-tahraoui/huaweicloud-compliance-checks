from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    ROOT_UNKNOWN,
    account_resource_id,
    manual,
    new_report,
    root_user_model,
)


class iam_root_mfa_enabled(Check):
    """Check that the root account has MFA enabled."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        resource_id = account_resource_id(iam_client, "root-user")
        if not iam_client.root_user_id:
            return [manual(new_report(self, iam_client, {}, resource_id, "root"), ROOT_UNKNOWN)]
        report = new_report(self, iam_client, root_user_model(iam_client), resource_id, "root")
        protect = iam_client.root_login_protect
        has_device = any(d.user_id == iam_client.root_user_id for d in iam_client.mfa_devices)
        vmfa_login = protect is not None and protect.enabled and protect.verification_method.lower() == "vmfa"
        if has_device or vmfa_login:
            report.status = "PASS"
            how = "a virtual MFA device is bound" if has_device else "login protection with a virtual MFA device is enabled"
            report.status_extended = f"MFA is enabled for the root account: {how}."
        elif "mfa_devices" in iam_client.unavailable and protect is None:
            manual(report, "The MFA state of the root account could not be read. Check the IAM permissions of the scanning credentials and review manually.")
        else:
            report.status = "FAIL"
            report.status_extended = "MFA is not enabled for the root account: no virtual MFA device is bound and login protection with a virtual MFA device is off."
        return [report]
