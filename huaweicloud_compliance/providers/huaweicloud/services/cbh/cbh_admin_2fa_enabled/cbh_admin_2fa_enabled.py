from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cbh.cbh_client import cbh_client
from huaweicloud_compliance.providers.huaweicloud.services.cbh.lib.cbh_helpers import (
    gap_findings,
    instance_report,
    label,
    set_result,
    sorted_instances,
)


class cbh_admin_2fa_enabled(Check):
    """Check that two-factor authentication is enabled for the administrators of every CBH instance.

    The setting lives inside the bastion host (System > Authentication settings) and Huawei Cloud
    does not expose it through its management APIs, so it cannot be read by a scan. The check
    lists every instance: PASS when the instance (id, server id or name) is recorded in
    ``cbh_admin_2fa_confirmed_instances`` of config/audit_config/cbh.yaml after a manual review,
    MANUAL otherwise. It never reports FAIL because the cloud gives no evidence of a missing setting.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        confirmed = {value.lower() for value in cbh_client.config_list("cbh_admin_2fa_confirmed_instances")}
        for instance in sorted_instances(cbh_client):
            if confirmed & {instance.id.lower(), instance.server_id.lower(), instance.name.lower()} - {""}:
                result = (
                    "PASS",
                    f"Two-factor authentication for the administrators of {label(instance)} is recorded as "
                    "confirmed in cbh_admin_2fa_confirmed_instances.",
                )
            else:
                result = (
                    "MANUAL",
                    f"Two-factor authentication for the administrators of {label(instance)} is a setting inside the "
                    "bastion host that the Huawei Cloud API does not expose. Check it in the CBH console "
                    "(System > Authentication settings) and record the instance in "
                    "cbh_admin_2fa_confirmed_instances.",
                )
            findings.append(set_result(instance_report(self, cbh_client, instance), result))
        findings.extend(gap_findings(self, cbh_client))
        return findings
