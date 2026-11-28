from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    account_resource_id,
    manual_for_missing,
    names_text,
    new_report,
)
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_service import matches


class iam_group_necessary_permissions(Check):
    """Check that user groups have the necessary permissions."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        skipped = manual_for_missing(self, iam_client, account_resource_id(iam_client, "group-permissions"), "group",
                                     "Group permissions", "role_assignments", "groups")
        if skipped:
            return [skipped]
        rules = [r for r in iam_client.config_rules("iam_group_required_permissions") if str(r.get("group", "")).strip()]
        findings = []
        for group in iam_client.groups:
            attached = [iam_client.permission_of(a.role_id) for a in iam_client.assignments_of("group", group.id)]
            required = []
            for rule in rules:
                if matches(str(rule["group"]), group.name, group.id):
                    required.extend(str(p).strip() for p in (rule.get("permissions") or []) if str(p).strip())
            missing = [r for r in dict.fromkeys(required) if not any(p.is_named(r) for p in attached)]
            report = new_report(self, iam_client, group, group.id, "group", group.name)
            if not attached:
                report.status = "FAIL"
                report.status_extended = f"User group {group.name} has no permissions assigned."
            elif missing:
                report.status = "FAIL"
                report.status_extended = f"User group {group.name} is missing the required permissions: {names_text(missing)}."
            else:
                report.status = "PASS"
                report.status_extended = f"User group {group.name} has {len(attached)} permission(s) assigned."
            findings.append(report)
        return findings
