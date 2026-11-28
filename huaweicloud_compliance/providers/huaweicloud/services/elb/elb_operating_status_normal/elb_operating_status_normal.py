from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client


class elb_operating_status_normal(Check):
    """Check if ELB load balancers have an ONLINE operating status."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        for lb in elb_client.load_balancers:
            if not lb.operating_status:
                continue
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=lb)
            report.region = lb.region
            report.resource_id = lb.id
            report.resource_arn = f"huaweicloud:elb:{lb.region}:{elb_client.audited_account}:loadbalancer/{lb.id}"
            if lb.operating_status == "ONLINE":
                report.status = "PASS"
                report.status_extended = f"ELB load balancer {lb.name} ({lb.id}) is ONLINE."
            else:
                report.status = "FAIL"
                report.status_extended = f"ELB load balancer {lb.name} ({lb.id}) has abnormal operating status {lb.operating_status}."
            findings.append(report)

        return findings
