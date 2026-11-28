from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client


class elb_listener_public_http_without_https(Check):
    """Check if public ELB HTTP listeners are protected by an HTTPS redirect."""

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        public_lb_ids = {lb.id: lb for lb in elb_client.load_balancers if lb.is_public}
        for listener in elb_client.listeners:
            if listener.protocol != "HTTP":
                continue
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=listener)
            report.region = listener.region
            report.resource_id = listener.id
            report.resource_arn = f"huaweicloud:elb:{listener.region}:{elb_client.audited_account}:listener/{listener.id}"
            is_public = any(lb_id in public_lb_ids for lb_id in listener.loadbalancer_ids)
            port = listener.protocol_port
            if not is_public:
                report.status = "PASS"
                report.status_extended = f"ELB HTTP listener {listener.name} ({listener.id}) on port {port} is not attached to a public load balancer."
            elif listener.redirects_to_https:
                report.status = "PASS"
                report.status_extended = f"Public ELB HTTP listener {listener.name} ({listener.id}) on port {port} redirects to an HTTPS listener."
            else:
                report.status = "FAIL"
                report.status_extended = f"Public ELB HTTP listener {listener.name} ({listener.id}) on port {port} is not protected by HTTPS."
            findings.append(report)

        return findings
