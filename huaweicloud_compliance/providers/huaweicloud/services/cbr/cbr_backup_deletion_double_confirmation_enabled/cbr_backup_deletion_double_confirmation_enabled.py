from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cbr.cbr_client import cbr_client


class cbr_backup_deletion_double_confirmation_enabled(Check):
    """Check that critical operation protection (a second confirmation) is enabled for the account.

    CBR asks for a second confirmation before critical operations such as deleting a backup only
    when the account enabled critical operation protection in IAM. It is an account setting, so
    the check returns one finding for the account.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        report = CheckReportHuaweiCloud(metadata=self.metadata(), resource={"operation_protection": cbr_client.operation_protection})
        report.region = cbr_client.region
        report.resource_id = f"{cbr_client.audited_account}-critical-operation-protection"
        report.resource_name = report.resource_id
        report.resource_arn = f"HUAWEICLOUD::IAM::{cbr_client.audited_account}:critical-operation-protection"
        if cbr_client.operation_protection is True:
            report.status = "PASS"
            report.status_extended = "Critical operation protection is enabled, so deleting a backup needs a second confirmation."
        elif cbr_client.operation_protection is False:
            report.status = "FAIL"
            report.status_extended = "Critical operation protection is not enabled, so a backup can be deleted without a second confirmation."
        else:
            report.status = "MANUAL"
            report.status_extended = (
                "The critical operation protection of the account could not be read. "
                "Check the IAM permissions of the scanning credentials and review it manually."
            )
        return [report]
