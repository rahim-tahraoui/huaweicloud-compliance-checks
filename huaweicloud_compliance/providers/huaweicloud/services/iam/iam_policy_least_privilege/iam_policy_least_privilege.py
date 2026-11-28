from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    account_resource_id,
    manual_for_missing,
    names_text,
    new_report,
)


class iam_policy_least_privilege(Check):
    """Check that custom policies do not grant wildcard actions on all resources."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        skipped = manual_for_missing(self, iam_client, account_resource_id(iam_client, "custom-policies"), "policy",
                                     "Least privilege", "custom_policies")
        if skipped:
            return [skipped]
        allowed = {s.lower() for s in iam_client.config_list("iam_least_privilege_allowed_wildcard_services")}
        findings = []
        for policy in sorted((p for p in iam_client.permissions.values() if p.custom), key=lambda p: p.name):
            broad = set()
            for statement in policy.statements:
                if not statement.is_allow or not statement.resource_is_unrestricted:
                    continue
                if statement.grants_all_actions:
                    broad.add("all actions of all services")
                broad.update(f"all {s} actions" for s in statement.service_wildcards if s not in allowed)
            report = new_report(self, iam_client, policy, policy.id, "policy", policy.label)
            if broad:
                report.status = "FAIL"
                report.status_extended = f"Custom policy {policy.label} grants {names_text(broad)} on all resources."
            else:
                report.status = "PASS"
                report.status_extended = f"Custom policy {policy.label} grants specific actions only."
            findings.append(report)
        return findings
