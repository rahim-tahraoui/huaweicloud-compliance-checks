from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    account_resource_id,
    manual,
    manual_for_missing,
    names_text,
    new_report,
)
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_service import matches


def _missing_agency(check, pattern):
    report = new_report(check, iam_client, {"agency": pattern}, pattern, "agency")
    report.status = "FAIL"
    report.status_extended = f"No agency named {pattern} exists, but a rule requires permissions for it."
    return report


class iam_agency_specified_policies_bound(Check):
    """Check that the specified permissions are bound to the agencies named in the rules."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        rules = [r for r in iam_client.config_rules("iam_agency_required_permissions") if str(r.get("agency", "")).strip()]
        if not rules:
            return [manual(new_report(self, iam_client, {}, account_resource_id(iam_client, "agency-permissions"), "agency"),
                           "No rules are configured. Set iam_agency_required_permissions in config/audit_config/iam.yaml to list the permissions each agency must have.")]
        skipped = manual_for_missing(self, iam_client, account_resource_id(iam_client, "agency-permissions"), "agency",
                                     "Agency permissions", "role_assignments", "agencies")
        if skipped:
            return [skipped]
        findings = []
        for agency in iam_client.agencies:
            required = []
            for rule in rules:
                if matches(str(rule["agency"]), agency.name, agency.id):
                    required.extend(str(p).strip() for p in (rule.get("permissions") or []) if str(p).strip())
            if not required:
                continue
            attached = [iam_client.permission_of(a.role_id) for a in iam_client.assignments_of("agency", agency.id)]
            missing = [r for r in dict.fromkeys(required) if not any(p.is_named(r) for p in attached)]
            report = new_report(self, iam_client, agency, agency.id, "agency", agency.name)
            if missing:
                report.status = "FAIL"
                report.status_extended = f"Agency {agency.name} is missing the required permissions: {names_text(missing)}."
            else:
                report.status = "PASS"
                report.status_extended = f"Agency {agency.name} has all required permissions."
            findings.append(report)
        for rule in rules:
            pattern = str(rule["agency"]).strip()
            if not any(c in pattern for c in "*?") and not any(matches(pattern, a.name, a.id) for a in iam_client.agencies):
                findings.append(_missing_agency(self, pattern))
        return findings
