"""Shared helpers of the KMS checks (kept out of check discovery by the ``lib`` folder)."""

from typing import Any, List

from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.kms.kms_service import KMS, KMSKey


def kms_arn(client: KMS, region: str, resource_id: str) -> str:
    return f"huaweicloud:kms:{region}:{client.audited_account}:key/{resource_id}"


def new_report(check: Check, client: KMS, key: KMSKey) -> CheckReportHuaweiCloud:
    """Create a finding for a key with region, id, name and ARN filled in."""
    report = CheckReportHuaweiCloud(metadata=check.metadata(), resource=key)
    report.region = key.region
    report.resource_id = key.id
    report.resource_name = key.alias or key.id
    report.resource_arn = kms_arn(client, key.region, key.id)
    return report


def manual(report: CheckReportHuaweiCloud, message: str) -> CheckReportHuaweiCloud:
    report.status = "MANUAL"
    report.status_extended = message
    return report


def manual_for_unreadable_regions(
    check: Check, client: KMS, what: str
) -> List[CheckReportHuaweiCloud]:
    """One MANUAL finding for every region where the key list could not be read."""
    findings = []
    for region in sorted(k.split(":", 1)[0] for k in client.unavailable if k.endswith(":keys")):
        resource_id = f"{client.audited_account}-{region}-keys"
        report = CheckReportHuaweiCloud(metadata=check.metadata(), resource={"unavailable": "keys"})
        report.region = region
        report.resource_id = resource_id
        report.resource_name = resource_id
        report.resource_arn = kms_arn(client, region, resource_id)
        findings.append(
            manual(
                report,
                f"{what} could not be evaluated in {region} because the keys could not be read from "
                "the API. Check the IAM permissions of the scanning credentials and review manually.",
            )
        )
    return findings


def names_text(items: Any, limit: int = 5) -> str:
    items = sorted(set(items))
    shown = ", ".join(items[:limit])
    return shown + (f" and {len(items) - limit} more" if len(items) > limit else "")
