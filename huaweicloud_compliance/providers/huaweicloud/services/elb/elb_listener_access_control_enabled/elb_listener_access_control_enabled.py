from huaweicloud_compliance.lib.check.models import Check, CheckReportHuaweiCloud
from huaweicloud_compliance.providers.huaweicloud.services.elb.elb_client import elb_client

CONFIG_PUBLIC_ONLY = "elb_listener_access_control_public_only"


class elb_listener_access_control_enabled(Check):
    """Check if ELB listeners have an IP whitelist or blacklist enabled.

    Set `elb_listener_access_control_public_only: true` in the audit config to
    evaluate only listeners that belong to load balancers with a public IP.
    """

    def execute(self) -> list[CheckReportHuaweiCloud]:
        findings = []

        public_only = (elb_client.audit_config or {}).get(CONFIG_PUBLIC_ONLY) is True
        public_lb_ids = {lb.id for lb in elb_client.load_balancers if lb.is_public}

        for listener in elb_client.listeners:
            # Listeners of gateway load balancers (protocol IP) have no access control.
            if listener.protocol == "IP":
                continue
            if public_only and not any(i in public_lb_ids for i in listener.loadbalancer_ids):
                continue
            report = CheckReportHuaweiCloud(metadata=self.metadata(), resource=listener)
            report.region = listener.region
            report.resource_id = listener.id
            report.resource_arn = f"huaweicloud:elb:{listener.region}:{elb_client.audited_account}:listener/{listener.id}"
            label = f"ELB listener {listener.name} ({listener.id})"
            if listener.ipgroup_enabled and listener.ipgroup_id:
                kind = {"white": "whitelist", "black": "blacklist"}.get(listener.ipgroup_type, "access control list")
                report.status = "PASS"
                report.status_extended = f"{label} has an IP {kind} enabled (IP group {listener.ipgroup_id})."
            else:
                report.status = "FAIL"
                report.status_extended = f"{label} has no IP whitelist or blacklist enabled."
            findings.append(report)

        return findings
