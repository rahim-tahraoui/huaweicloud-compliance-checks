from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client


class elb_without_vpc(Check):
    """Check if ELB load balancers are associated with a VPC."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        for lb in elb_client.load_balancers:
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=lb)
            report.region = lb.region
            report.resource_id = lb.id
            report.resource_arn = f"huaweicloud:elb:{lb.region}:{elb_client.audited_account}:loadbalancer/{lb.id}"
            if lb.vpc_id:
                report.status = "PASS"
                report.status_extended = f"ELB load balancer {lb.name} ({lb.id}) is associated with VPC {lb.vpc_id}."
            else:
                report.status = "FAIL"
                report.status_extended = f"ELB load balancer {lb.name} ({lb.id}) is not associated with any VPC."
            findings.append(report)

        return findings
