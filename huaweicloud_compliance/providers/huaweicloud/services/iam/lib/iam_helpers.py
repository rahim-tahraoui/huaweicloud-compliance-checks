"""Shared helpers of the IAM checks (kept out of check discovery by the ``lib`` folder)."""

from typing import Any, Iterable, List, Optional, Tuple

from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_service import (
    IAM,
    Permission,
    matches,
)


def iam_arn(account: str, resource_type: str, resource_id: str) -> str:
    return f"HUAWEICLOUD::IAM::{account}:{resource_type}/{resource_id}"


def new_report(
    check: Check,
    client: IAM,
    resource: Any,
    resource_id: str,
    resource_type: str,
    name: str = "",
) -> CheckReportHuaweiCloud:
    """Create a finding with region, id, name and ARN filled in (status is set by the caller)."""
    report = CheckReportHuaweiCloud(metadata=check.metadata(), resource=resource)
    report.region = client.region
    report.resource_id = resource_id
    report.resource_name = name or resource_id
    report.resource_arn = iam_arn(client.audited_account, resource_type, resource_id)
    return report


def manual(report: CheckReportHuaweiCloud, message: str) -> CheckReportHuaweiCloud:
    report.status = "MANUAL"
    report.status_extended = message
    return report


def missing_data(client: IAM, *datasets: str) -> List[str]:
    """The requested datasets that could not be read from the API."""
    return [d for d in datasets if d in client.unavailable]


def manual_for_missing(
    check: Check, client: IAM, resource_id: str, resource_type: str, what: str, *datasets: str
) -> Optional[CheckReportHuaweiCloud]:
    """A MANUAL finding when one of the datasets is unavailable, otherwise None."""
    missing = missing_data(client, *datasets)
    if not missing:
        return None
    return manual(
        new_report(check, client, {"unavailable": missing}, resource_id, resource_type),
        f"{what} could not be evaluated because IAM data could not be read "
        f"({', '.join(missing)}). Check the IAM permissions of the scanning credentials and review manually.",
    )


def account_resource_id(client: IAM, suffix: str) -> str:
    return f"{client.audited_account}-{suffix}"


def permissions_of_user(client: IAM, user_id: str) -> List[Tuple[Permission, str]]:
    """Every permission the user has, with how it is obtained (directly or through a group)."""
    result: List[Tuple[Permission, str]] = []
    for assignment in client.assignments_of("user", user_id):
        result.append((client.permission_of(assignment.role_id), "directly"))
    for group in client.groups_of_user(user_id):
        for assignment in client.assignments_of("group", group.id):
            result.append((client.permission_of(assignment.role_id), f"group {group.name}"))
    return result


def names_text(items: Iterable[str], limit: int = 5) -> str:
    items = sorted(set(items))
    shown = ", ".join(items[:limit])
    return shown + (f" and {len(items) - limit} more" if len(items) > limit else "")


def evaluate_intended_attachments(
    check: Check, client: IAM, kind: str, config_name: str, label: str
) -> List[CheckReportHuaweiCloud]:
    """Shared logic of iam_policy_/iam_role_attached_to_intended_principals.

    For every configured rule, the permission must be attached to the listed users,
    groups and agencies and to nobody else.
    """
    rules = [r for r in client.config_rules(config_name) if str(r.get("permission", "")).strip()]
    if not rules:
        return [
            manual(
                new_report(
                    check, client, {}, account_resource_id(client, f"{label}-attachments"), "attachment"
                ),
                f"No rules are configured. Set {config_name} in config/audit_config/iam.yaml "
                f"to list the users, groups and agencies each {label} may be attached to.",
            )
        ]
    findings: List[CheckReportHuaweiCloud] = []
    unavailable = manual_for_missing(
        check, client, account_resource_id(client, f"{label}-attachments"), "attachment",
        f"The {label} attachments", "role_assignments",
    )
    if unavailable:
        return [unavailable]

    principal_types = (("user", "users"), ("group", "groups"), ("agency", "agencies"))
    for rule in rules:
        wanted = str(rule["permission"]).strip()
        ids = {p.id for p in client.permissions.values() if p.kind == kind and p.is_named(wanted)}
        attached = {
            (a.subject_type, a.subject_id) for a in client.role_assignments if a.role_id in ids
        }
        unexpected: List[str] = []
        missing: List[str] = []
        for subject_type, key in principal_types:
            allowed = [str(x).strip() for x in (rule.get(key) or []) if str(x).strip()]
            names = client.principal_names(subject_type)
            attached_here = {sid for st, sid in attached if st == subject_type}
            for sid in attached_here:
                principal_names = names.get(sid, [sid]) + [sid]
                if not any(matches(a, *principal_names) for a in allowed):
                    unexpected.append(f"{subject_type} {names.get(sid, [sid])[0]}")
            for pattern in allowed:
                if not any(matches(pattern, *(names.get(sid, [sid]) + [sid])) for sid in attached_here):
                    missing.append(f"{subject_type} {pattern}")
        report = new_report(check, client, rule, wanted, "permission", wanted)
        if unexpected or missing:
            parts = []
            if unexpected:
                parts.append(f"it is attached to unexpected principals: {names_text(unexpected)}")
            if missing:
                parts.append(f"it is not attached to: {names_text(missing)}")
            report.status = "FAIL"
            report.status_extended = f"The {label} {wanted} is not attached as intended; " + "; ".join(parts) + "."
        else:
            report.status = "PASS"
            report.status_extended = f"The {label} {wanted} is attached only to the intended principals."
        findings.append(report)
    return findings


def root_user_model(client: IAM):
    """The account (root) user as a model, used as the resource of root findings."""
    from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_service import IAMUser

    return IAMUser(
        id=client.root_user_id,
        name="root",
        is_root=True,
        access_keys=client.root_access_keys,
    )


ROOT_UNKNOWN = (
    "The root (account) user could not be identified. Scan with the root account's "
    "credentials or set iam_root_user_id in config/audit_config/iam.yaml."
)
