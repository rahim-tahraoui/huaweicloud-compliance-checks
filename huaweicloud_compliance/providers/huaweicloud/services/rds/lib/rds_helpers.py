"""Shared helpers of the RDS checks (kept out of check discovery by the ``lib`` folder)."""

from typing import Any, List, Optional, Tuple

from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_service import (
    RDS,
    RDSInstance,
)


def label(instance: RDSInstance) -> str:
    return f"RDS instance {instance.name} ({instance.id})"


def instance_report(check: Check, client: RDS, instance: RDSInstance) -> CheckReportHuaweiCloud:
    """A finding for one instance (status is set by the caller)."""
    report = CheckReportHuaweiCloud(metadata=check.metadata(), resource=instance)
    report.region = instance.region
    report.resource_id = instance.id
    report.resource_name = instance.name or instance.id
    report.resource_arn = f"huaweicloud:rds:{instance.region}:{client.audited_account}:instance/{instance.id}"
    return report


def set_result(report: CheckReportHuaweiCloud, result: Tuple[str, str]) -> CheckReportHuaweiCloud:
    report.status, report.status_extended = result
    return report


def instances_of(client: RDS, *engine_keys: str) -> List[RDSInstance]:
    """The instances of the given engines (see RDSInstance.engine_key), in a stable order."""
    return sorted(
        (i for i in client.instances if i.engine_key in engine_keys),
        key=lambda i: (i.region, i.name, i.id),
    )


def gap_findings(check: Check, client: RDS) -> List[CheckReportHuaweiCloud]:
    """One MANUAL finding when instances of some regions could not be listed.

    The per-instance loop of a check cannot see them, and a partial scan must not look clean.
    """
    unreadable = client.unreadable_instance_regions()
    if not unreadable:
        return []
    report = CheckReportHuaweiCloud(metadata=check.metadata(), resource={"unavailable": unreadable})
    report.region = unreadable[0]
    report.resource_id = f"{client.audited_account}-rds-instances"
    report.resource_name = report.resource_id
    report.resource_arn = f"HUAWEICLOUD::RDS::{client.audited_account}:instances"
    report.status = "MANUAL"
    report.status_extended = (
        f"RDS instances could not be listed in {', '.join(unreadable)}, so they were not evaluated. "
        "Check the RDS permissions of the scanning credentials and review these regions manually."
    )
    return [report]


# --------------------------------------------------------------------------- #
# Audit logging, per engine (shared by rds_audit_log_enabled and the engine checks)
# --------------------------------------------------------------------------- #
def mysql_audit_result(instance: RDSInstance) -> Tuple[str, str]:
    policy = instance.audit_policy
    if policy is None:
        return "MANUAL", (
            f"The audit log policy of {label(instance)} could not be read. Check the RDS permissions "
            "of the scanning credentials and review it manually."
        )
    if policy.keep_days > 0:
        return "PASS", f"{label(instance)} has audit logging enabled (logs are kept {policy.keep_days} days)."
    return "FAIL", f"{label(instance)} does not have audit logging enabled."


def parameter_of(instance: RDSInstance, name: str) -> Tuple[Optional[str], Optional[Tuple[str, str]]]:
    """(value, None) or (None, MANUAL result) when the parameter cannot be read."""
    if instance.parameters is None:
        return None, (
            "MANUAL",
            f"The parameters of {label(instance)} could not be read. Check the RDS permissions of the "
            "scanning credentials and review it manually.",
        )
    if name not in instance.parameters:
        return None, ("MANUAL", f"The API did not return the parameter {name} of {label(instance)}. Review it manually.")
    return instance.parameters[name], None


def postgresql_audit_result(instance: RDSInstance) -> Tuple[str, str]:
    value, problem = parameter_of(instance, "pgaudit.log")
    if problem:
        return problem
    classes = [c.strip().lower() for c in value.split(",") if c.strip()]
    active = [c for c in classes if c != "none" and not c.startswith("-")]
    if active:
        return "PASS", f"{label(instance)} has audit logging enabled (pgaudit.log: {', '.join(active)})."
    return "FAIL", f"{label(instance)} does not have audit logging enabled (pgaudit.log is off)."
