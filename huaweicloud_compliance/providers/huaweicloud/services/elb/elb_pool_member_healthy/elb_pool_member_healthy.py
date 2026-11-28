from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client


class elb_pool_member_healthy(Check):
    """Check if ELB backend pool members are healthy."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        for member in elb_client.members:
            if member.operating_status == "NO_MONITOR" or not member.operating_status:
                continue
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=member)
            report.region = member.region
            report.resource_id = member.id
            report.resource_arn = f"huaweicloud:elb:{member.region}:{elb_client.audited_account}:member/{member.id}"
            target = f"{member.address}:{member.protocol_port}" if member.address else member.id
            if member.operating_status == "ONLINE":
                report.status = "PASS"
                report.status_extended = f"ELB member {target} ({member.id}) in pool {member.pool_id} is ONLINE."
            else:
                report.status = "FAIL"
                report.status_extended = f"ELB member {target} ({member.id}) in pool {member.pool_id} is unhealthy (operating status {member.operating_status})."
            findings.append(report)

        return findings
