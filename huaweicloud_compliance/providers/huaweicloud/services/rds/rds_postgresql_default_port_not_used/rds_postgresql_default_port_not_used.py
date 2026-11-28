from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.rds.lib.rds_helpers import (
    gap_findings,
    instance_report,
    instances_of,
    label,
    set_result,
)
from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_client import rds_client

POSTGRESQL_DEFAULT_PORT = 5432


class rds_postgresql_default_port_not_used(Check):
    """Check that RDS for PostgreSQL instances do not listen on the default port (5432)."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        for instance in instances_of(rds_client, "postgresql"):
            if instance.port is None:
                result = ("MANUAL", f"The API did not return the port of {label(instance)}. Review it manually.")
            elif instance.port == POSTGRESQL_DEFAULT_PORT:
                result = ("FAIL", f"{label(instance)} uses the default port {POSTGRESQL_DEFAULT_PORT}.")
            else:
                result = ("PASS", f"{label(instance)} uses port {instance.port}, not the default {POSTGRESQL_DEFAULT_PORT}.")
            findings.append(set_result(instance_report(self, rds_client, instance), result))
        findings.extend(gap_findings(self, rds_client))
        return findings
