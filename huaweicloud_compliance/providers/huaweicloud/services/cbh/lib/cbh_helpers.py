"""Shared helpers of the CBH checks (kept out of check discovery by the ``lib`` folder)."""

from typing import List, Tuple

from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cbh.cbh_service import (
    CBH,
    CBHInstance,
)


def label(instance: CBHInstance) -> str:
    return f"CBH instance {instance.name or instance.id} ({instance.id})"


def instance_report(check: Check, client: CBH, instance: CBHInstance) -> CheckReportHuaweiCloud:
    """A finding for one instance (status is set by the caller)."""
    report = CheckReportHuaweiCloud(metadata=check.metadata(), resource=instance)
    report.region = instance.region
    report.resource_id = instance.id
    report.resource_name = instance.name or instance.id
    report.resource_arn = f"huaweicloud:cbh:{instance.region}:{client.audited_account}:instance/{instance.id}"
    return report


def set_result(report: CheckReportHuaweiCloud, result: Tuple[str, str]) -> CheckReportHuaweiCloud:
    report.status, report.status_extended = result
    return report


def sorted_instances(client: CBH) -> List[CBHInstance]:
    return sorted(client.instances, key=lambda i: (i.region, i.name, i.id))


def gap_findings(check: Check, client: CBH) -> List[CheckReportHuaweiCloud]:
    """One MANUAL finding when instances of some regions could not be listed.

    The per-instance loop of a check cannot see them, and a partial scan must not look clean.
    """
    unreadable = client.unreadable_instance_regions()
    if not unreadable:
        return []
    report = CheckReportHuaweiCloud(metadata=check.metadata(), resource={"unavailable": unreadable})
    report.region = unreadable[0]
    report.resource_id = f"{client.audited_account}-cbh-instances"
    report.resource_name = report.resource_id
    report.resource_arn = f"HUAWEICLOUD::CBH::{client.audited_account}:instances"
    report.status = "MANUAL"
    report.status_extended = (
        f"CBH instances could not be listed in {', '.join(unreadable)}, so they were not evaluated. "
        "Check the CBH permissions of the scanning credentials and review these regions manually."
    )
    return [report]
