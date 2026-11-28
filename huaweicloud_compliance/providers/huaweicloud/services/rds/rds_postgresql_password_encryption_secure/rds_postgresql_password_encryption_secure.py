from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.rds.lib.rds_helpers import (
    gap_findings,
    instance_report,
    instances_of,
    label,
    parameter_of,
    set_result,
)
from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_client import rds_client

PARAMETER = "password_encryption"


class rds_postgresql_password_encryption_secure(Check):
    """Check that PostgreSQL hashes DB account passwords with a secure algorithm.

    The values that count as secure are rds_postgresql_secure_password_encryption (default scram-sha-256).
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        secure = {v.lower() for v in rds_client.config_list("rds_postgresql_secure_password_encryption")}
        for instance in instances_of(rds_client, "postgresql"):
            value, problem = parameter_of(instance, PARAMETER)
            if problem:
                result = problem
            elif (value or "").strip().lower() in secure:
                result = ("PASS", f"{label(instance)} hashes passwords with {value}.")
            else:
                result = ("FAIL", f"{label(instance)} has {PARAMETER} set to '{value}', which is not a secure algorithm ({', '.join(sorted(secure))}).")
            findings.append(set_result(instance_report(self, rds_client, instance), result))
        findings.extend(gap_findings(self, rds_client))
        return findings
