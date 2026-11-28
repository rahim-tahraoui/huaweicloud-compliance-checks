from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client


class elb_loadbalancer_has_listeners(Check):
    """Check if ELB load balancers have at least one listener."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        for lb in elb_client.load_balancers:
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=lb)
            report.region = lb.region
            report.resource_id = lb.id
            report.resource_arn = f"huaweicloud:elb:{lb.region}:{elb_client.audited_account}:loadbalancer/{lb.id}"
            if lb.listener_ids:
                report.status = "PASS"
                report.status_extended = f"ELB load balancer {lb.name} ({lb.id}) has {len(lb.listener_ids)} listener(s)."
            else:
                report.status = "FAIL"
                report.status_extended = f"ELB load balancer {lb.name} ({lb.id}) has no listeners."
            findings.append(report)

        return findings
