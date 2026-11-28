from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cbh.cbh_client import cbh_client
from huaweicloud_compliance.providers.huaweicloud.services.cbh.lib.cbh_helpers import (
    gap_findings,
    instance_report,
    label,
    set_result,
    sorted_instances,
)


class cbh_cloud_eye_enabled(Check):
    """Check that Cloud Eye monitors every CBH instance.

    An instance passes when an enabled Cloud Eye alarm rule of the bastion host namespace
    (SYS.CBH) covers it: either a rule for the whole product or a rule that lists the instance
    (directly or through a resource group).
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        for instance in sorted_instances(cbh_client):
            monitored = cbh_client.monitoring_state(instance)
            if monitored is True:
                result = ("PASS", f"{label(instance)} is monitored by an enabled Cloud Eye alarm rule.")
            elif monitored is False:
                result = ("FAIL", f"{label(instance)} is not covered by any enabled Cloud Eye alarm rule of the CBH namespace.")
            else:
                result = (
                    "MANUAL",
                    f"The Cloud Eye alarm rules for {label(instance)} could not be fully read. "
                    "Check the Cloud Eye permissions of the scanning credentials and review it manually.",
                )
            findings.append(set_result(instance_report(self, cbh_client, instance), result))
        findings.extend(gap_findings(self, cbh_client))
        return findings
