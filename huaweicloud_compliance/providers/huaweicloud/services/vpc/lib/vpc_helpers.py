"""Shared helpers of the VPC checks (kept out of check discovery by the ``lib`` folder)."""

from typing import Any, List

from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.vpc.vpc_service import VPC


def vpc_arn(client: VPC, region: str, resource_type: str, resource_id: str) -> str:
    return f"huaweicloud:vpc:{region}:{client.audited_account}:{resource_type}/{resource_id}"


def new_report(
    check: Check, client: VPC, resource: Any, region: str, resource_id: str,
    resource_type: str, name: str = "",
) -> CheckReportHuaweiCloud:
    """Create a finding with region, id, name and ARN filled in (status is set by the caller)."""
    report = CheckReportHuaweiCloud(metadata=check.metadata(), resource=resource)
    report.region = region
    report.resource_id = resource_id
    report.resource_name = name or resource_id
    report.resource_arn = vpc_arn(client, region, resource_type, resource_id)
    return report


def manual(report: CheckReportHuaweiCloud, message: str) -> CheckReportHuaweiCloud:
    report.status = "MANUAL"
    report.status_extended = message
    return report


def unavailable_regions(client: VPC, dataset: str) -> List[str]:
    """Regions in which the dataset could not be read."""
    return sorted(k.split(":", 1)[0] for k in client.unavailable if k.endswith(f":{dataset}"))


def manual_for_regions(
    check: Check, client: VPC, dataset: str, resource_type: str, what: str
) -> List[CheckReportHuaweiCloud]:
    """One MANUAL finding for every region where the dataset could not be read."""
    return [
        manual(
            new_report(check, client, {"unavailable": dataset}, region,
                       f"{client.audited_account}-{region}-{dataset.replace('_', '-')}", resource_type),
            f"{what} could not be evaluated in {region} because the data could not be read "
            "from the API. Check the IAM permissions of the scanning credentials and review manually.",
        )
        for region in unavailable_regions(client, dataset)
    ]


def names_text(items, limit: int = 5) -> str:
    items = sorted(set(items))
    shown = ", ".join(items[:limit])
    return shown + (f" and {len(items) - limit} more" if len(items) > limit else "")
