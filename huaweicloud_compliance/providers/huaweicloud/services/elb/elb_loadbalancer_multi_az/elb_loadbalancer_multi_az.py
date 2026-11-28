from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client

MIN_AVAILABILITY_ZONES = 2


class elb_loadbalancer_multi_az(Check):
    """Check if ELB load balancers are deployed in at least two availability zones."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        for lb in elb_client.load_balancers:
            zones = sorted(set(lb.availability_zones))
            if not zones:
                # The API did not return the zones, so there is nothing to evaluate.
                continue
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=lb)
            report.region = lb.region
            report.resource_id = lb.id
            report.resource_arn = f"huaweicloud:elb:{lb.region}:{elb_client.audited_account}:loadbalancer/{lb.id}"
            if len(zones) >= MIN_AVAILABILITY_ZONES:
                report.status = "PASS"
                report.status_extended = f"ELB load balancer {lb.name} ({lb.id}) is deployed in {len(zones)} availability zones ({', '.join(zones)})."
            else:
                report.status = "FAIL"
                report.status_extended = f"ELB load balancer {lb.name} ({lb.id}) is deployed in only one availability zone ({zones[0]})."
            findings.append(report)

        return findings
