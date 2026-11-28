from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.cfw.cfw_client import cfw_client
from huaweicloud_compliance.providers.huaweicloud.services.cfw.lib.cfw_helpers import (
    firewall_report,
    gap_findings,
    label,
    set_result,
    sorted_firewalls,
    status_text,
)


class cfw_protection_enabled(Check):
    """Check that CFW is enabled and checks and protects network traffic.

    A firewall passes when it is running and protects at least one EIP or VPC. When the audited
    regions have no firewall at all, one FAIL finding for the account is returned.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []
        firewalls = sorted_firewalls(cfw_client)
        for firewall in firewalls:
            if firewall.status != 2:
                result = ("FAIL", f"{label(firewall)} is not running (status: {status_text(firewall)}).")
            elif firewall.protected_eips is None or firewall.protected_vpcs is None:
                result = ("MANUAL", f"What {label(firewall)} protects could not be read. Review it manually.")
            elif firewall.protected_eips + firewall.protected_vpcs > 0:
                result = (
                    "PASS",
                    f"{label(firewall)} is running and protects {firewall.protected_eips} EIP(s) and {firewall.protected_vpcs} VPC(s).",
                )
            else:
                result = ("FAIL", f"{label(firewall)} is running but protects no EIP and no VPC, so no traffic is checked.")
            findings.append(set_result(firewall_report(self, cfw_client, firewall), result))
        findings.extend(gap_findings(self, cfw_client))
        if not firewalls and not findings:
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource={"firewalls": 0})
            report.region = cfw_client.region
            report.resource_id = f"{cfw_client.audited_account}-cfw-firewalls"
            report.resource_name = report.resource_id
            report.resource_arn = f"HUAWEICLOUD::CFW::{cfw_client.audited_account}:firewalls"
            report.status = "FAIL"
            report.status_extended = "No CFW firewall was found in the audited regions, so network traffic is not checked by Cloud Firewall."
            findings.append(report)
        return findings
