from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client

WEB_PROTOCOLS = ("HTTP", "HTTPS", "TERMINATED_HTTPS")


class elb_loadbalancer_waf_protected(Check):
    """Check if ELB load balancers that serve web traffic are connected to WAF.

    A load balancer counts as connected to WAF when the API returns a
    `waf_failure_action`. Only load balancers with HTTP or HTTPS listeners are
    evaluated.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        web_lb_ids = {
            lb_id
            for listener in elb_client.listeners
            if listener.protocol in WEB_PROTOCOLS
            for lb_id in listener.loadbalancer_ids
        }

        for lb in elb_client.load_balancers:
            if lb.id not in web_lb_ids:
                continue
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=lb)
            report.region = lb.region
            report.resource_id = lb.id
            report.resource_arn = f"huaweicloud:elb:{lb.region}:{elb_client.audited_account}:loadbalancer/{lb.id}"
            if lb.waf_failure_action:
                report.status = "PASS"
                report.status_extended = f"ELB load balancer {lb.name} ({lb.id}) is connected to WAF (failure action: {lb.waf_failure_action})."
            else:
                report.status = "FAIL"
                report.status_extended = f"ELB load balancer {lb.name} ({lb.id}) serves HTTP/HTTPS listeners without WAF protection."
            findings.append(report)

        return findings
