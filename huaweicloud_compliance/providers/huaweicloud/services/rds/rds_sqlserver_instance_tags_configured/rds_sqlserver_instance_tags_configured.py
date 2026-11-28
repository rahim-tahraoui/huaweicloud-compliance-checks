from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.rds.lib.rds_helpers import (
    gap_findings,
    instance_report,
    instances_of,
    label,
    set_result,
)
from huaweicloud_compliance.providers.huaweicloud.services.rds.rds_client import rds_client


class rds_sqlserver_instance_tags_configured(Check):
    """Check that RDS for SQL Server instances have tags.

    Without input an instance passes with at least one tag. With rds_required_tag_keys it
    must have every listed key.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        required = rds_client.config_list("rds_required_tag_keys")
        for instance in instances_of(rds_client, "sqlserver"):
            tags = instance.tags
            if tags is None:
                result = ("MANUAL", f"The API did not return the tags of {label(instance)}. Review it manually.")
            elif required:
                missing = [k for k in required if k not in tags]
                result = (
                    ("FAIL", f"{label(instance)} is missing the required tag(s): {', '.join(missing)}.")
                    if missing
                    else ("PASS", f"{label(instance)} has all required tags ({', '.join(required)}).")
                )
            elif tags:
                result = ("PASS", f"{label(instance)} has {len(tags)} tag(s).")
            else:
                result = ("FAIL", f"{label(instance)} has no tags.")
            findings.append(set_result(instance_report(self, rds_client, instance), result))
        findings.extend(gap_findings(self, rds_client))
        return findings
