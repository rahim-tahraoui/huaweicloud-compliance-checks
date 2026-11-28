from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_client import kms_client
from huaweicloud_compliance.providers.huaweicloud.services.kms.lib.kms_helpers import (
    manual_for_unreadable_regions,
)


class kms_key_not_pending_deletion(Check):
    """Check if KMS keys are not in pending deletion state."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        # A region whose keys could not be read must not look like a region without findings.
        findings = manual_for_unreadable_regions(self, kms_client, "The key state")

        for key in kms_client.keys:
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=key)
            report.region = key.region
            report.resource_id = key.id
            report.resource_arn = f"huaweicloud:kms:{key.region}:{kms_client.audited_account}:key/{key.id}"

            if key.state == "4":
                report.status = "FAIL"
                report.status_extended = (
                    f"KMS key {key.alias} ({key.id}) is in pending deletion state."
                )
            else:
                report.status = "PASS"
                report.status_extended = f"KMS key {key.alias} ({key.id}) is not in pending deletion state (state: {key.state})."

            findings.append(report)

        return findings
