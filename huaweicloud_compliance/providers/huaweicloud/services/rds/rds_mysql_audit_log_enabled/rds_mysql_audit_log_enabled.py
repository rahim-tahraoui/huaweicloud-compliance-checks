from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.rds.lib.rds_helpers import (
    gap_findings,
    instance_report,
    instances_of,
    mysql_audit_result,
    set_result,
)
from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_client import rds_client


class rds_mysql_audit_log_enabled(Check):
    """Check that RDS for MySQL instances have audit logging enabled (audit log policy)."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = [
            set_result(instance_report(self, rds_client, i), mysql_audit_result(i))
            for i in instances_of(rds_client, "mysql")
        ]
        findings.extend(gap_findings(self, rds_client))
        return findings
