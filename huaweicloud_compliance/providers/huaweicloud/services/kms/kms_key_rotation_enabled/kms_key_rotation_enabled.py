from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_client import kms_client
from huaweicloud_compliance.providers.huaweicloud.services.kms.lib.kms_helpers import (
    manual_for_unreadable_regions,
)


class kms_key_rotation_enabled(Check):
    """Check if KMS keys have rotation enabled.

    Only keys that can be rotated are evaluated: symmetric keys that KMS created. Imported
    keys, asymmetric keys, signing keys and default master keys cannot be rotated, so they
    are skipped. A key whose rotation status could not be read is reported as MANUAL.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        # A region whose keys could not be read must not look like a region without findings.
        findings = manual_for_unreadable_regions(self, kms_client, "Key rotation")

        for key in kms_client.keys:
            if not getattr(key, "rotation_applicable", True):
                continue
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=key)
            report.region = key.region
            report.resource_id = key.id
            report.resource_arn = f"huaweicloud:kms:{key.region}:{kms_client.audited_account}:key/{key.id}"

            if not getattr(key, "rotation_status_known", True):
                report.status = "MANUAL"
                report.status_extended = (
                    f"The rotation status of KMS key {key.alias} ({key.id}) could not be read; "
                    "review it manually."
                )
            elif key.is_rotation_enabled:
                report.status = "PASS"
                report.status_extended = (
                    f"KMS key {key.alias} ({key.id}) has rotation enabled "
                    f"with period {key.rotation_period}."
                )
            else:
                report.status = "FAIL"
                report.status_extended = (
                    f"KMS key {key.alias} ({key.id}) does not have rotation enabled."
                )

            findings.append(report)

        return findings
