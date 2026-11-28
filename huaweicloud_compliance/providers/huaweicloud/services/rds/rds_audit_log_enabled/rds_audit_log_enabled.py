from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.rds.lib.rds_helpers import (
    gap_findings,
    instance_report,
    instances_of,
    mysql_audit_result,
    postgresql_audit_result,
    set_result,
)
from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_client import rds_client


class rds_audit_log_enabled(Check):
    """Check that RDS instances have database audit logging enabled.

    MySQL is evaluated through the audit log policy and PostgreSQL through the pgaudit.log
    parameter. Other engines are not evaluated.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        for instance in instances_of(rds_client, "mysql", "postgresql"):
            evaluate = mysql_audit_result if instance.engine_key == "mysql" else postgresql_audit_result
            findings.append(set_result(instance_report(self, rds_client, instance), evaluate(instance)))
        findings.extend(gap_findings(self, rds_client))
        return findings
