from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.rds.lib.rds_helpers import (
    gap_findings,
    instance_report,
    instances_of,
    label,
    set_result,
)
from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_client import rds_client


class rds_mysql_ssl_enabled(Check):
    """Check that RDS for MySQL instances have SSL enabled, so data in transit is encrypted."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        for instance in instances_of(rds_client, "mysql"):
            if instance.ssl_enabled is None:
                result = ("MANUAL", f"The API did not return the SSL setting of {label(instance)}. Review it manually.")
            elif instance.ssl_enabled:
                result = ("PASS", f"{label(instance)} has SSL enabled.")
            else:
                result = ("FAIL", f"{label(instance)} does not have SSL enabled, so connections are not encrypted.")
            findings.append(set_result(instance_report(self, rds_client, instance), result))
        findings.extend(gap_findings(self, rds_client))
        return findings
