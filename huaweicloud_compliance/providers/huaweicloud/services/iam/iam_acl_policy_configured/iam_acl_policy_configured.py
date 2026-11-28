from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.iam.iam_client import iam_client
from huaweicloud_compliance.providers.huaweicloud.services.iam.lib.iam_helpers import (
    account_resource_id,
    manual,
    new_report,
)


class iam_acl_policy_configured(Check):
    """Check that console and API access control policies restrict the allowed addresses."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        wanted = [t.lower() for t in iam_client.config_list("iam_acl_types")]
        for acl_type in ("console", "api"):
            if acl_type not in wanted:
                continue
            resource_id = account_resource_id(iam_client, f"{acl_type}-acl")
            policy = getattr(iam_client, f"{acl_type}_acl")
            if policy is None:
                findings.append(manual(new_report(self, iam_client, {}, resource_id, "acl"),
                                       f"The {acl_type} access control policy could not be read. Check the IAM permissions of the scanning credentials and review manually."))
                continue
            report = new_report(self, iam_client, policy, resource_id, "acl")
            if policy.is_restricted:
                report.status = "PASS"
                report.status_extended = f"The {acl_type} access control policy restricts the allowed addresses."
            elif policy.allows_all_addresses:
                report.status = "FAIL"
                report.status_extended = f"The {acl_type} access control policy allows every address (0.0.0.0/0)."
            else:
                report.status = "FAIL"
                report.status_extended = f"No allowed addresses are configured in the {acl_type} access control policy."
            findings.append(report)
        return findings
