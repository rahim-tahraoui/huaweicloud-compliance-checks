"""Shared helpers of the CFW checks (kept out of check discovery by the ``lib`` folder)."""

from typing import List, Tuple

from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cfw.cfw_service import (
    CFW,
    FIREWALL_STATUS,
    Firewall,
)


def label(firewall: Firewall) -> str:
    return f"CFW firewall {firewall.name or firewall.id} ({firewall.id})"


def status_text(firewall: Firewall) -> str:
    return FIREWALL_STATUS.get(firewall.status, f"status {firewall.status}")


def firewall_report(check: Check, client: CFW, firewall: Firewall) -> CheckReportHuaweiCloud:
    """A finding for one firewall (status is set by the caller)."""
    report = CheckReportHuaweiCloud(metadata=check.metadata(), resource=firewall)
    report.region = firewall.region
    report.resource_id = firewall.id
    report.resource_name = firewall.name or firewall.id
    report.resource_arn = f"huaweicloud:cfw:{firewall.region}:{client.audited_account}:firewall/{firewall.id}"
    return report


def set_result(report: CheckReportHuaweiCloud, result: Tuple[str, str]) -> CheckReportHuaweiCloud:
    report.status, report.status_extended = result
    return report


def sorted_firewalls(client: CFW) -> List[Firewall]:
    return sorted(client.firewalls, key=lambda f: (f.region, f.name, f.id))


def gap_findings(check: Check, client: CFW) -> List[CheckReportHuaweiCloud]:
    """One MANUAL finding when the firewalls of some regions could not be listed.

    The per-firewall loop of a check cannot see them, and a partial scan must not look clean.
    """
    unreadable = client.unreadable_regions()
    if not unreadable:
        return []
    report = CheckReportHuaweiCloud(metadata=check.metadata(), resource={"unavailable": unreadable})
    report.region = unreadable[0]
    report.resource_id = f"{client.audited_account}-cfw-firewalls"
    report.resource_name = report.resource_id
    report.resource_arn = f"HUAWEICLOUD::CFW::{client.audited_account}:firewalls"
    report.status = "MANUAL"
    report.status_extended = (
        f"CFW firewalls could not be listed in {', '.join(unreadable)}, so they were not evaluated. "
        "Check the CFW permissions of the scanning credentials and review these regions manually."
    )
    return [report]
