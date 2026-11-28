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

PARAMETER = "authentication_timeout"


class rds_postgresql_authentication_timeout_configured(Check):
    """Check that the client authentication timeout (seconds) of PostgreSQL is between 1 and a maximum.

    The maximum is rds_postgresql_authentication_timeout_max_seconds (default 60).
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        maximum = rds_client.config_int("rds_postgresql_authentication_timeout_max_seconds")
        for instance in instances_of(rds_client, "postgresql"):
            value, problem = parameter_of(instance, PARAMETER)
            if problem:
                result = problem
            elif not (value or "").strip().isdigit():
                result = ("MANUAL", f"The parameter {PARAMETER} of {label(instance)} has the value '{value}', which is not a number of seconds. Review it manually.")
            elif 1 <= int(value) <= maximum:
                result = ("PASS", f"{label(instance)} has {PARAMETER} set to {value} seconds (maximum {maximum}).")
            else:
                result = ("FAIL", f"{label(instance)} has {PARAMETER} set to {value} seconds; it must be between 1 and {maximum}.")
            findings.append(set_result(instance_report(self, rds_client, instance), result))
        findings.extend(gap_findings(self, rds_client))
        return findings
